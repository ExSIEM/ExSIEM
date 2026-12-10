import { ContentPackDialog } from "@/components/ContentPackDialog";
import { Share2 } from "lucide-react";
import { TenantPicker } from "@/components/TenantPicker";
import { IngestLedgerCard, SourceClocksCard } from "@/components/AssuranceCards";
import { useState, useEffect, useCallback, lazy, Suspense } from "react";
import { AddSourceGuide, SourceStatusCard } from "@/components/logsources/GetLogsIn";
import { useLocation, useSearch } from "wouter";
import { RoleGuard } from "@/components/RoleGuard";
// The Test logs tab is the Log Simulator screen itself, loaded when opened.
const LogSimulatorTab = lazy(() => import("@/pages/log-simulator").then((m) => ({ default: m.LogSimulatorTab })));
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { NumberInput } from "@/components/ui/number-input";
import { Textarea } from "@/components/ui/textarea";
import { Badge } from "@/components/ui/badge";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogFooter, DialogDescription } from "@/components/ui/dialog";
import { SourceActivationGuide } from "@/components/SourceActivationGuide";
import { GateVerdictsSection } from "@/components/GateVerdictsSection";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import { InheritedBadge, OptOutButton, PropagatedBadge, PropagationSwitches, usePropagationScope } from "@/components/tenants/PropagationControls";
import { copyText } from "@/lib/copyText";
import { useDropzone } from "react-dropzone";
import { useRole } from "@/hooks/useRole";
import {
  Plus,
  Search,
  Server,
  Wifi,
  Globe,
  Trash2,
  Edit,
  RefreshCw,
  Loader2,
  CheckCircle,
  XCircle,
  Pause,
  Play,
  Settings,
  Upload,
  FileText,
  Download,
  HelpCircle,
  Info,
  AlertCircle,
  Code,
  Copy,
  Sparkles,
  Shield,
  Plug,
  Radio,
  Activity,
  Clock,
  CheckCircle2,
  Cable,
  Wand2,
} from "lucide-react";
import { Switch } from "@/components/ui/switch";
import SIEMNavigation from "@/components/SIEMNavigation";
import { PageContainer } from "@/components/layout/PageContainer";
import ForwardersPanel from "@/components/ForwardersPanel";
import { isIpOrCidr, IP_OR_CIDR_MESSAGE } from "@shared/netAddress";
import { useExternalAddress } from "@/hooks/useExternalAddress";
import { ExternalAddressNotice } from "@/components/ExternalAddressNotice";
import { formatDateTime, formatNumber } from "@/lib/clock";
import { suggestParserFromSamples, PARSER_STANDARD_FIELDS } from "@shared/parserSuggest";

interface LogSource {
  id: string;
  name: string;
  description?: string;
  sourceType: string;
  parserType?: string;
  listenPort?: number;
  sourceIp?: string;
  isEnabled?: boolean;
  status: string;
  lastEventAt?: string;
  lastPolledAt?: string;
  pollIntervalMinutes?: number;
  apiEndpoint?: string;
  eventsReceived: number;
  eventsPerSecond?: number | null;
  errorCount: number;
  lastError?: string;
  tenantId: string;
  createdBy?: string;
  createdAt: string;
  updatedAt?: string;
}

const statusColors: Record<string, string> = {
  active: "bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-200",
  configuring: "bg-yellow-100 text-yellow-800 dark:bg-yellow-900 dark:text-yellow-200",
  paused: "bg-muted text-muted-foreground",
  error: "bg-red-100 text-red-800 dark:bg-red-900 dark:text-red-200"
};

function HealthDot({ source }: { source: LogSource }) {
  const staleMs = source.lastEventAt && !isNaN(new Date(source.lastEventAt).getTime())
    ? Date.now() - new Date(source.lastEventAt).getTime()
    : Infinity;
  const staleHours = staleMs / 3_600_000;
  if (source.status === "error" || (source.errorCount > 0 && source.status === "active")) {
    return <span className="inline-block w-2.5 h-2.5 rounded-full bg-red-500 animate-pulse shrink-0" title="Source has errors" />;
  }
  if (source.status === "paused") {
    return <span className="inline-block w-2.5 h-2.5 rounded-full bg-muted-foreground/60 shrink-0" title="Source is paused" />;
  }
  if (source.status === "active" && staleHours > 24) {
    return <span className="inline-block w-2.5 h-2.5 rounded-full bg-yellow-500 shrink-0" title="No events in 24+ hours — check source" />;
  }
  if (source.status === "active" && staleHours > 1) {
    return <span className="inline-block w-2.5 h-2.5 rounded-full bg-yellow-400 shrink-0" title="No events in 1+ hour" />;
  }
  if (source.status === "active") {
    return <span className="inline-block w-2.5 h-2.5 rounded-full bg-green-500 animate-pulse shrink-0" title="Receiving events" />;
  }
  return <span className="inline-block w-2.5 h-2.5 rounded-full bg-muted-foreground/40 shrink-0" />;
}

const sourceTypeIcons: Record<string, any> = {
  syslog_udp: Server,
  syslog_tcp: Server,
  syslog_tls: Server,
  webhook: Globe,
  agent: Wifi,
  cloud_api: Globe,
  file_watch: Server,
  kafka: Server,
  beats: Server,
};

const SOURCE_TYPE_LABELS: Record<string, string> = {
  syslog_udp: "Syslog UDP",
  syslog_tcp: "Syslog TCP",
  syslog_tls: "Syslog TLS",
  webhook: "Webhook",
  agent: "Agent",
  cloud_api: "Cloud API",
  file_watch: "File Watch",
  kafka: "Kafka",
  beats: "Beats",
};

const PARSER_TYPE_LABELS: Record<string, string> = {
  auto: "Auto-detect",
  syslog_rfc3164: "Syslog RFC 3164",
  syslog_rfc5424: "Syslog RFC 5424",
  json: "JSON",
  cef: "CEF",
  leef: "LEEF",
  csv: "CSV",
  regex: "Regex",
  grok: "Grok",
};

const VALID_SOURCE_TYPES = Object.keys(SOURCE_TYPE_LABELS);
const VALID_PARSER_TYPES = Object.keys(PARSER_TYPE_LABELS);

// Parse a single CSV line respecting quoted fields
function parseCSVLine(line: string): string[] {
  const result: string[] = [];
  let current = "";
  let inQuotes = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') { current += '"'; i++; }
      else { inQuotes = !inQuotes; }
    } else if (ch === ',' && !inQuotes) {
      result.push(current.trim());
      current = "";
    } else {
      current += ch;
    }
  }
  result.push(current.trim());
  return result;
}

const CSV_TEMPLATE = `name,description,sourceType,parserType,listenPort,sourceIp,hostname,cveIds,assetGroup
Main Firewall,Primary perimeter firewall,syslog_udp,syslog_rfc5424,5514,10.0.1.1,fw01.corp.example.com,,Network
Web Server 1,Production web server,syslog_tcp,syslog_rfc3164,5514,10.0.1.10,web01.corp.example.com,,DMZ
API Gateway,Cloud API gateway logs,webhook,auto,,,,,
Network Switch,Core network switch,syslog_udp,cef,5514,10.0.1.254,sw-core-01,CVE-2023-20198,Infrastructure`;

const CVE_CSV_TEMPLATE = `name,description,sourceType,parserType,listenPort,sourceIp,hostname,cveIds,assetGroup
Apache Log4j App Server,Log4Shell exposure monitoring,syslog_udp,auto,5514,10.0.2.15,app01.corp.example.com,"CVE-2021-44228,CVE-2021-45046",Production
Exchange Mail Server,ProxyLogon/SSRF monitoring,syslog_tcp,auto,5514,10.0.2.20,exchange01.corp.example.com,"CVE-2021-26855,CVE-2021-27065",Email Infrastructure
Cisco IOS Router,IOS XE Web UI exploit monitoring,syslog_udp,syslog_rfc3164,5514,10.0.1.1,rtr-core-01.corp.example.com,CVE-2023-20198,Network
Fortinet Firewall,SSL-VPN auth bypass monitoring,syslog_udp,syslog_rfc5424,5514,10.0.1.254,fg-perimeter-01.corp.example.com,"CVE-2022-40684,CVE-2023-27997",Perimeter
Windows Domain Controller,Print spooler / Kerberos monitoring,syslog_tcp,auto,5514,10.0.3.10,dc01.corp.example.com,"CVE-2021-34527,CVE-2022-33679",Active Directory
VMware vCenter,vSphere remote code exec monitoring,syslog_udp,auto,5514,10.0.4.1,vcenter.corp.example.com,"CVE-2021-21985,CVE-2021-22005",Virtualisation`;

const CSV_FORMAT_INSTRUCTIONS = `
Your CSV file should have these columns (columns 6–9 are optional):

1. name (required)          — Unique name for the log source
2. description (optional)   — Brief description of what this source monitors
3. sourceType (required)    — One of: ${VALID_SOURCE_TYPES.join(', ')}
4. parserType (optional)    — One of: ${VALID_PARSER_TYPES.join(', ')} (default: auto)
5. listenPort (optional)    — Syslog listener port (default: 5514). Multiple sources
                              can share the same port — one listener receives all.
6. sourceIp (optional)      — Device IP address or CIDR (e.g., 10.0.1.15 or 10.0.0.0/24)
7. hostname (optional)      — Device hostname (e.g., fw01.corp.example.com)
8. cveIds (optional)        — CVE IDs this source monitors, comma-separated and quoted
                              e.g., "CVE-2021-44228,CVE-2023-27997"
9. assetGroup (optional)    — Asset classification (e.g., Production, DMZ, Network)

Tips:
- Columns can be in any order — the header row is used to identify them.
- Columns 6–9 are stored in the source description for full-text search in log queries.
- Quote any field that contains a comma (e.g., cveIds with multiple values).
`;

interface ParsedLogSource {
  name: string;
  description: string;
  sourceType: string;
  parserType: string;
  listenPort?: number;
  sourceIp?: string;
  hostname?: string;
  cveIds?: string;
  assetGroup?: string;
  isValid: boolean;
  errors: string[];
}

// Cloud API vendor quick-start templates
const CLOUD_API_TEMPLATES: Array<{
  name: string;
  label: string;
  endpoint: string;
  authType: string;
  eventsPath?: string;
  timestampField?: string;
  messageField?: string;
  cursorField?: string;
  cursorParam?: string;
}> = [
  { name: "CrowdStrike Falcon", label: "CrowdStrike", endpoint: "https://api.crowdstrike.com/incidents/queries/incidents/v1", authType: "bearer", eventsPath: "resources", timestampField: "created", messageField: "description", cursorField: "offset", cursorParam: "offset" },
  { name: "Cisco Secure Endpoint (AMP)", label: "Cisco SecureEP", endpoint: "https://api.amp.cisco.com/v1/events", authType: "basic", eventsPath: "data", timestampField: "date", messageField: "event_type", cursorField: "next", cursorParam: "offset" },
  { name: "Cisco Umbrella (DNS Security)", label: "Cisco Umbrella", endpoint: "https://reports.api.umbrella.com/v2/organizations/{orgId}/activity", authType: "bearer", eventsPath: "data", timestampField: "timestamp", messageField: "verdict", cursorField: "from", cursorParam: "from" },
  { name: "Cisco Meraki Network Events", label: "Cisco Meraki", endpoint: "https://api.meraki.com/api/v1/networks/{networkId}/events", authType: "api_key", eventsPath: "events", timestampField: "occurredAt", messageField: "type", cursorField: "endingBefore", cursorParam: "startingAfter" },
  { name: "Cisco Duo Auth Log", label: "Cisco Duo", endpoint: "https://api-{host}.duosecurity.com/admin/v2/logs/authentication", authType: "basic", eventsPath: "response.authlogs", timestampField: "isotimestamp", messageField: "reason", cursorField: "next_offset", cursorParam: "next_offset" },
  { name: "Cisco Talos / SecureX Threat Response", label: "Cisco SecureX", endpoint: "https://visibility.amp.cisco.com/iroh/iroh-enrich/observe/observables", authType: "bearer", eventsPath: "data", timestampField: "created", messageField: "value", cursorField: "after", cursorParam: "after" },
  { name: "Okta System Log", label: "Okta", endpoint: "https://{yourDomain}.okta.com/api/v1/logs", authType: "api_key", eventsPath: "", timestampField: "published", messageField: "displayMessage", cursorField: "id", cursorParam: "since" },
  { name: "Microsoft Defender 365", label: "MS Defender", endpoint: "https://api.security.microsoft.com/api/incidents", authType: "bearer", eventsPath: "value", timestampField: "createdTime", messageField: "incidentName", cursorField: "id", cursorParam: "filter" },
  { name: "Microsoft 365 Audit (Management Activity)", label: "MS 365 Audit", endpoint: "https://manage.office.com/api/v1.0/{tenantId}/activity/feed/subscriptions/content?contentType=Audit.General", authType: "bearer", eventsPath: "", timestampField: "contentCreated", messageField: "contentUri", cursorField: "contentId", cursorParam: "startTime" },
  { name: "Microsoft Sentinel Incidents", label: "MS Sentinel", endpoint: "https://management.azure.com/subscriptions/{subId}/resourceGroups/{rg}/providers/Microsoft.OperationalInsights/workspaces/{ws}/providers/Microsoft.SecurityInsights/incidents?api-version=2023-02-01", authType: "bearer", eventsPath: "value", timestampField: "properties.createdTimeUtc", messageField: "properties.title", cursorField: "id", cursorParam: "$skiptoken" },
  { name: "Azure Entra ID (AAD)", label: "Azure Entra", endpoint: "https://graph.microsoft.com/v1.0/auditLogs/signIns", authType: "bearer", eventsPath: "value", timestampField: "createdDateTime", messageField: "userDisplayName", cursorField: "id", cursorParam: "filter" },
  { name: "AWS CloudTrail (via API GW)", label: "AWS CloudTrail", endpoint: "https://your-api-gw.execute-api.region.amazonaws.com/cloudtrail/events", authType: "api_key", eventsPath: "Events", timestampField: "EventTime", messageField: "EventName", cursorField: "NextToken", cursorParam: "NextToken" },
  { name: "GCP Audit Logs", label: "GCP Audit", endpoint: "https://logging.googleapis.com/v2/entries:list", authType: "bearer", eventsPath: "entries", timestampField: "timestamp", messageField: "jsonPayload.message", cursorField: "nextPageToken", cursorParam: "pageToken" },
  { name: "Palo Alto Cortex XDR", label: "Cortex XDR", endpoint: "https://api-{fqdn}.xdr.us.paloaltonetworks.com/public_api/v1/incidents/get_incidents", authType: "api_key", eventsPath: "reply.incidents", timestampField: "creation_time", messageField: "incident_name", cursorField: "modification_time", cursorParam: "modification_time" },
  { name: "SentinelOne Threats", label: "SentinelOne", endpoint: "https://{your-domain}.sentinelone.net/web/api/v2.1/threats", authType: "api_key", eventsPath: "data", timestampField: "createdAt", messageField: "threatInfo.threatName", cursorField: "id", cursorParam: "cursor" },
  { name: "Cloudflare Audit Logs", label: "Cloudflare", endpoint: "https://api.cloudflare.com/client/v4/accounts/{accountId}/audit_logs", authType: "api_key", eventsPath: "result", timestampField: "when", messageField: "action.type", cursorField: "id", cursorParam: "before" },
  { name: "Duo Security Auth Log", label: "Duo Security", endpoint: "https://api-{host}.duosecurity.com/admin/v2/logs/authentication", authType: "basic", eventsPath: "response.authlogs", timestampField: "isotimestamp", messageField: "reason", cursorField: "next_offset", cursorParam: "next_offset" },
  { name: "GitHub Audit Log", label: "GitHub Audit", endpoint: "https://api.github.com/orgs/{org}/audit-log", authType: "bearer", eventsPath: "", timestampField: "@timestamp", messageField: "action", cursorField: "id", cursorParam: "after" },
  { name: "Darktrace", label: "Darktrace", endpoint: "https://your-instance.darktrace.com/modelbreaches", authType: "custom", eventsPath: "", timestampField: "time", messageField: "model.name", cursorField: "pbid", cursorParam: "starttime" },
  { name: "Tenable.io Vulnerabilities", label: "Tenable", endpoint: "https://cloud.tenable.com/workbenches/assets/vulnerabilities/vulnerability/info", authType: "api_key", eventsPath: "data", timestampField: "last_seen", messageField: "plugin.name", cursorField: "id", cursorParam: "last_updated" },
  { name: "Qualys VMDR", label: "Qualys", endpoint: "https://qualysapi.qg1.apps.qualys.com/api/2.0/fo/asset/host/vm/detection/", authType: "basic", eventsPath: "HOST_LIST.HOST", timestampField: "LAST_SCAN_DATETIME", messageField: "DNS", cursorField: "ID", cursorParam: "id_min" },
  { name: "Zscaler NSS", label: "Zscaler", endpoint: "https://{tenant}.zscalerthree.net/api/v1/nssAlerts", authType: "bearer", eventsPath: "alerts", timestampField: "time", messageField: "action", cursorField: "id", cursorParam: "startTime" },
  { name: "Vectra AI Detections", label: "Vectra AI", endpoint: "https://{brain-ip}/api/v3.3/search/detections", authType: "bearer", eventsPath: "results", timestampField: "last_timestamp", messageField: "type_vname", cursorField: "id", cursorParam: "ordering" },
  { name: "Proofpoint SIEM API", label: "Proofpoint", endpoint: "https://tap-api-v2.proofpoint.com/v2/siem/all", authType: "basic", eventsPath: "messagesDelivered", timestampField: "GUID", messageField: "subject", cursorField: "sinceSeconds", cursorParam: "sinceSeconds" },
  { name: "Mimecast SIEM API", label: "Mimecast", endpoint: "https://eu-api.mimecast.com/api/audit/get-siem-logs", authType: "custom", eventsPath: "data", timestampField: "datetime", messageField: "action", cursorField: "pageToken", cursorParam: "pageToken" },
  { name: "Jamf Pro Audit", label: "Jamf Pro", endpoint: "https://{yourJamfInstance}.jamfcloud.com/JSSResource/audit", authType: "basic", eventsPath: "audit_logs", timestampField: "datetime", messageField: "action", cursorField: "id", cursorParam: "start" },
  { name: "Atlassian Jira Audit", label: "Jira Audit", endpoint: "https://{yourDomain}.atlassian.net/rest/api/3/auditing/record", authType: "basic", eventsPath: "records", timestampField: "created", messageField: "summary", cursorField: "offset", cursorParam: "offset" },
  { name: "Salesforce Event Log", label: "Salesforce", endpoint: "https://{instance}.salesforce.com/services/data/v59.0/query?q=SELECT+Id,EventType,LogDate+FROM+EventLogFile", authType: "bearer", eventsPath: "records", timestampField: "LogDate", messageField: "EventType", cursorField: "Id", cursorParam: "cursor" },
  { name: "Generic REST API", label: "Custom API", endpoint: "", authType: "bearer", eventsPath: "data", timestampField: "timestamp", messageField: "message", cursorField: "id", cursorParam: "after" },
];

// ── Platform API pull integration metadata ──────────────────────────────────
type PlatformKey =
  | "crowdstrike" | "sentinelone" | "ms_defender" | "aws_securityhub"
  | "okta" | "github_audit" | "cloudflare" | "duo" | "azure_entra"
  | "gcp_audit" | "palo_alto" | "splunk" | "carbon_black" | "elastic"
  | "cisco_umbrella" | "m365_audit" | "ms_sentinel"
  | "m365_mailbox" | "gmail_mailbox";

interface PlatformApiMeta {
  label: string;
  color: string;
  authNote: string;
  setupGuide: string;
  fields: { key: string; label: string; type?: string; placeholder?: string; help?: string; extra?: boolean }[];
}

const PLATFORM_API_META: Record<PlatformKey, PlatformApiMeta> = {
  crowdstrike:     { label: "CrowdStrike Falcon",    color: "text-red-400",     authNote: "OAuth2 Client Credentials",
    setupGuide: "CrowdStrike Console → Support & Resources → API Clients & Keys → Add new API client (Detections:Read scope)",
    fields: [
      { key: "baseUrl",       label: "Base URL",       placeholder: "https://api.crowdstrike.com" },
      { key: "clientId",      label: "Client ID",      placeholder: "OAuth2 Client ID" },
      { key: "clientSecret",  label: "Client Secret",  type: "password", placeholder: "OAuth2 Client Secret" },
    ] },
  sentinelone:     { label: "SentinelOne",            color: "text-purple-400",  authNote: "API Token",
    setupGuide: "SentinelOne Console → Settings → Users → Service Users → Create service user, then generate API token",
    fields: [
      { key: "baseUrl",   label: "Management URL", placeholder: "https://usea1.sentinelone.net" },
      { key: "apiToken",  label: "API Token",       type: "password", placeholder: "API token from service user" },
    ] },
  ms_defender:     { label: "Microsoft Defender",     color: "text-blue-400",    authNote: "Azure App Registration (OAuth2)",
    setupGuide: "Azure Portal → App Registrations → New registration → API permissions: SecurityEvents.Read.All → Certificates & secrets → New secret",
    fields: [
      { key: "clientId",       label: "App (client) ID",   placeholder: "Azure App client ID" },
      { key: "clientSecret",   label: "Client Secret",     type: "password" },
      { key: "azureTenantId",  label: "Azure Tenant ID",   placeholder: "Azure Directory (tenant) ID", extra: true },
    ] },
  aws_securityhub: { label: "AWS Security Hub",       color: "text-orange-400",  authNote: "IAM Access Keys (Sig v4)",
    setupGuide: "AWS IAM → Users → Create user with SecurityHub:GetFindings permission → Security credentials → Create access key",
    fields: [
      { key: "awsAccessKeyId",     label: "Access Key ID",     placeholder: "AKIA...", extra: true },
      { key: "awsSecretAccessKey", label: "Secret Access Key", type: "password", extra: true },
      { key: "awsRegion",          label: "Region",            placeholder: "us-east-1", extra: true },
    ] },
  okta:            { label: "Okta System Log",         color: "text-sky-400",     authNote: "SSWS API Token",
    setupGuide: "Okta Admin Console → Security → API → Tokens → Create Token. Requires okta.logs.read scope.",
    fields: [
      { key: "baseUrl",  label: "Okta Domain", placeholder: "https://yourorg.okta.com" },
      { key: "apiToken", label: "SSWS Token",  type: "password", placeholder: "SSWS token from Okta admin" },
    ] },
  github_audit:    { label: "GitHub Audit Log",        color: "text-foreground/80",    authNote: "Personal Access Token",
    setupGuide: "GitHub → Settings → Developer settings → Personal access tokens (classic) → Generate with read:audit_log scope",
    fields: [
      { key: "apiToken",  label: "Personal Access Token", type: "password", placeholder: "github_pat_..." },
      { key: "githubOrg", label: "Organization",          placeholder: "your-org-name", extra: true },
    ] },
  cloudflare:      { label: "Cloudflare",              color: "text-yellow-400",  authNote: "Scoped API Token",
    setupGuide: "Cloudflare Dashboard → My Profile → API Tokens → Create Token with Logs:Read permission for the zone",
    fields: [
      { key: "apiToken", label: "API Token", type: "password" },
      { key: "zoneId",   label: "Zone ID",   placeholder: "Zone ID from Cloudflare overview page", extra: true },
    ] },
  duo:             { label: "Duo Security",            color: "text-green-400",   authNote: "HMAC-SHA1 signed (ikey + skey)",
    setupGuide: "Duo Admin Panel → Applications → Protect an Application → Admin API. Copy the API hostname, integration key (ikey), and secret key (skey).",
    fields: [
      { key: "baseUrl",       label: "API Hostname",      placeholder: "https://api-XXXXXXXX.duosecurity.com" },
      { key: "clientId",      label: "Integration Key (ikey)", placeholder: "DIxxxxxxxxxx" },
      { key: "clientSecret",  label: "Secret Key (skey)",  type: "password", placeholder: "Duo secret key" },
    ] },
  azure_entra:     { label: "Azure Entra ID",          color: "text-blue-300",    authNote: "Azure App Registration (OAuth2)",
    setupGuide: "Azure Portal → App Registrations → New registration → API permissions: AuditLog.Read.All → Certificates & secrets → New secret",
    fields: [
      { key: "clientId",       label: "App (client) ID",   placeholder: "Azure App client ID" },
      { key: "clientSecret",   label: "Client Secret",     type: "password" },
      { key: "azureTenantId",  label: "Azure Tenant ID",   placeholder: "Azure Directory (tenant) ID", extra: true },
    ] },
  gcp_audit:       { label: "GCP Cloud Audit Logs",    color: "text-cyan-400",    authNote: "Bearer Token (Service Account)",
    setupGuide: "GCP Console → IAM → Service Accounts → Create with roles/logging.viewer → Keys → Add key → JSON. Run: gcloud auth print-access-token",
    fields: [
      { key: "apiToken",     label: "Bearer Access Token", type: "password", placeholder: "ya29...." },
      { key: "gcpProjectId", label: "Project ID",          placeholder: "my-gcp-project-id", extra: true },
    ] },
  palo_alto:       { label: "Palo Alto Cortex XDR",   color: "text-orange-300",  authNote: "HMAC-SHA256 signed API Key",
    setupGuide: "Cortex XDR → Settings → Configurations → API Keys → Add Key (Advanced). Copy the key ID and key value.",
    fields: [
      { key: "baseUrl",  label: "API URL",    placeholder: "https://api.xdr.us.paloaltonetworks.com" },
      { key: "clientId", label: "API Key ID", placeholder: "Numeric key ID from Cortex XDR" },
      { key: "apiToken", label: "API Key",    type: "password", placeholder: "Cortex XDR API key value" },
    ] },
  splunk:          { label: "Splunk Enterprise/Cloud", color: "text-green-300",   authNote: "API Token (Bearer)",
    setupGuide: "Splunk Web → Settings → Tokens → New Token. Requires search capability. For Splunk Cloud use the search REST API on port 8089.",
    fields: [
      { key: "baseUrl",       label: "Splunk URL",    placeholder: "https://splunk.example.com:8089" },
      { key: "apiToken",      label: "API Token",     type: "password", placeholder: "Splunk API token" },
      { key: "splunkSearch",  label: "Search Query",  placeholder: "search index=main earliest=-5m | head 200", extra: true },
    ] },
  carbon_black:    { label: "VMware Carbon Black",     color: "text-teal-400",    authNote: "Org Key + API Token",
    setupGuide: "Carbon Black Cloud Console → Settings → API Access → Add Access Level (org.alerts READ) → Add API Key. Copy the Org Key, API ID, and API Secret Key.",
    fields: [
      { key: "baseUrl",  label: "CB Cloud URL", placeholder: "https://defense.conferdeploy.net" },
      { key: "clientId", label: "Org Key",      placeholder: "Carbon Black organization key" },
      { key: "apiToken", label: "API Token",    type: "password", placeholder: "API ID/API Secret Key (combined)" },
    ] },
  elastic:         { label: "Elasticsearch / Elastic", color: "text-yellow-300",  authNote: "API Key",
    setupGuide: "Kibana → Stack Management → Security → API Keys → Create API key with read permissions on your log indices.",
    fields: [
      { key: "baseUrl",       label: "Elasticsearch URL", placeholder: "https://elastic.example.com:9200" },
      { key: "apiToken",      label: "API Key",           type: "password", placeholder: "Elasticsearch API key" },
      { key: "elasticIndex",  label: "Index Pattern",     placeholder: "logs-* or security-*", extra: true },
    ] },
  cisco_umbrella:  { label: "Cisco Umbrella",          color: "text-cyan-300",    authNote: "OAuth2 API Key + Secret",
    setupGuide: "Umbrella Dashboard → Admin → API Keys → Add (Umbrella Reporting). Copy the key & secret. The Organization ID is shown in the URL of any dashboard page (number after /o/).",
    fields: [
      { key: "clientId",         label: "API Key",         placeholder: "Umbrella API key" },
      { key: "clientSecret",     label: "API Secret",      type: "password", placeholder: "Umbrella API secret" },
      { key: "umbrella_org_id",  label: "Organization ID", placeholder: "Numeric org id from dashboard URL", extra: true },
    ] },
  m365_audit:      { label: "Microsoft 365 Audit (Unified)", color: "text-blue-200", authNote: "Azure App Reg (OAuth2) + ActivityFeed.Read",
    setupGuide: "Azure Portal → App Registrations → New registration → API permissions: Office 365 Management APIs → ActivityFeed.Read (and ActivityFeed.ReadDlp if needed). Grant admin consent. Create a client secret. Subscribe to Audit.General once on first poll (handled automatically).",
    fields: [
      { key: "clientId",            label: "App (client) ID", placeholder: "Azure App client ID" },
      { key: "clientSecret",        label: "Client Secret",   type: "password" },
      { key: "azure_tenant_id",     label: "Azure Tenant ID", placeholder: "Azure Directory (tenant) ID", extra: true },
      { key: "m365_content_type",   label: "Content Type",    placeholder: "Audit.General | Audit.Exchange | Audit.SharePoint | Audit.AzureActiveDirectory", extra: true },
    ] },
  ms_sentinel:     { label: "Microsoft Sentinel",       color: "text-blue-500",    authNote: "Azure App Reg (OAuth2) + Sentinel Reader",
    setupGuide: "Azure Portal → App Registrations → New registration → Grant the app the 'Microsoft Sentinel Reader' role on the workspace. Create a client secret. The poller pulls incidents from your Log Analytics workspace.",
    fields: [
      { key: "clientId",                  label: "App (client) ID",   placeholder: "Azure App client ID" },
      { key: "clientSecret",              label: "Client Secret",     type: "password" },
      { key: "azure_tenant_id",           label: "Azure Tenant ID",   placeholder: "Azure Directory (tenant) ID", extra: true },
      { key: "azure_subscription_id",     label: "Subscription ID",   placeholder: "Azure Subscription ID", extra: true },
      { key: "azure_resource_group",      label: "Resource Group",    placeholder: "RG containing the Sentinel workspace", extra: true },
      { key: "sentinel_workspace_name",   label: "Workspace Name",    placeholder: "Log Analytics workspace name", extra: true },
    ] },
  // Reported-phishing mailboxes — server/mailboxPoller.ts. Setup steps (Entra
  // app registration + Application Access Policy; Google service account +
  // domain-wide delegation) are in docs/LOG_INGESTION_GUIDE.md.
  m365_mailbox:    { label: "Microsoft 365 Reported-Phishing Mailbox", color: "text-amber-300", authNote: "Entra App Reg (OAuth2) + Mail.Read application permission",
    setupGuide: "Entra admin center → App registrations → New registration → API permissions → Microsoft Graph → Application permissions → Mail.Read → Grant admin consent → Certificates & secrets → New client secret. Then scope the app to this ONE mailbox with an Exchange Online Application Access Policy (New-ApplicationAccessPolicy -AccessRight RestrictAccess). Test fetches the newest message and shows the parsed event without storing it. See docs/LOG_INGESTION_GUIDE.md → Reported phishing mailbox.",
    fields: [
      { key: "clientId",        label: "App (client) ID",  placeholder: "Entra app client ID" },
      { key: "clientSecret",    label: "Client Secret",    type: "password" },
      { key: "azure_tenant_id", label: "Azure Tenant ID",  placeholder: "Directory (tenant) ID", extra: true },
      { key: "mailbox",         label: "Mailbox address",  placeholder: "phishing@corp.example", extra: true, help: "The mailbox users forward phish to. Events are stored with source mailbox:<address>." },
      { key: "mail_folder",     label: "Folder (optional)", placeholder: "inbox", extra: true, help: "Well-known folder name or folder id. Default: inbox." },
      { key: "mark_as_read",    label: "Mark as read after ingest", placeholder: "false", extra: true, help: "true/false. Default: neither mark nor move — the poller cursors by receivedDateTime." },
      { key: "move_to_folder",  label: "Move to folder after ingest (optional)", placeholder: "archive (well-known name or folder id)", extra: true },
    ] },
  gmail_mailbox:   { label: "Google Workspace Reported-Phishing Mailbox", color: "text-red-300", authNote: "Service account + domain-wide delegation (gmail.readonly)",
    setupGuide: "Google Cloud console → IAM & Admin → Service Accounts → Create → Keys → Add key (JSON). Enable the Gmail API on the project. Google Admin console → Security → Access and data control → API controls → Domain-wide delegation → Add new: the service account's client ID with scope https://www.googleapis.com/auth/gmail.readonly (gmail.modify if you enable mark-as-read or move). Paste the JSON key below. Test fetches the newest message and shows the parsed event without storing it. See docs/LOG_INGESTION_GUIDE.md → Reported phishing mailbox.",
    fields: [
      { key: "service_account_credential", label: "Service-account JSON key", type: "password", placeholder: "Paste the downloaded JSON key file", extra: true, help: "Stored encrypted; only client_email and private_key are read from it." },
      { key: "mailbox",         label: "Mailbox address",  placeholder: "phishing@corp.example", extra: true, help: "The mailbox the service account impersonates (must be in the delegated domain)." },
      { key: "mail_folder",     label: "Label (optional)", placeholder: "INBOX", extra: true, help: "Gmail label id. Default: INBOX." },
      { key: "mark_as_read",    label: "Mark as read after ingest", placeholder: "false", extra: true, help: "true/false. Default: neither mark nor move — the poller cursors by historyId." },
      { key: "move_to_folder",  label: "Move to label after ingest (optional)", placeholder: "Label id, e.g. Label_12345", extra: true },
    ] },
};

const ALL_PLATFORM_KEYS = Object.keys(PLATFORM_API_META) as PlatformKey[];

interface EdrCollectorRow {
  id: string;
  name: string;
  platform: PlatformKey;
  baseUrl: string | null;
  enabled: boolean;
  pollInterval: number;
  lastPolledAt: string | null;
  lastError: string | null;
  eventsCollected: number;
  extraConfig: Record<string, string>;
}

export default function LogSources() {
  // The address a FORWARDER will connect to. Not window.location.origin: these
  // endpoint URLs are pasted into Fluent Bit, Filebeat, rsyslog, a firewall's
  // log-export config and curl on other hosts, where an administrator's own
  // http://127.0.0.1:5000 names that machine instead of ExSIEM. See
  // client/src/hooks/useExternalAddress.ts.
  const externalAddress = useExternalAddress();
  const externalOrigin = externalAddress.origin;
  const [searchQuery, setSearchQuery] = useState("");
  const [isCreateOpen, setIsCreateOpen] = useState(false);
  const [guideOpen, setGuideOpen] = useState(false);
  // The open tab is in the address (?tab=…), so "fix it" links from the source
  // status and the setup checklist land on the tab they mean.
  const [, navigateTab] = useLocation();
  const tabParam = new URLSearchParams(useSearch()).get("tab");
  const LOG_SOURCE_TABS = ["sources", "add", "platform-api", "forwarders", "custom-parsers", "parse-health", "gate", "test-logs"];
  const activeTab = tabParam && LOG_SOURCE_TABS.includes(tabParam) ? tabParam : "sources";
  const setActiveTab = (tab: string) => navigateTab(tab === "sources" ? "/log-sources" : `/log-sources?tab=${tab}`, { replace: true });
  // Set only when a rotation succeeded server-side but the clipboard copy did
  // not. Holds the one and only copy of the new plaintext token.
  const [uncopiedToken, setUncopiedToken] = useState<string | null>(null);
  const [retryCopyFailed, setRetryCopyFailed] = useState(false);
  const [newSourceToken, setNewSourceToken] = useState<{ name: string; token: string; id: string; sourceType?: string } | null>(null);
  const [isBulkUploadOpen, setIsBulkUploadOpen] = useState(false);
  const [selectedSource, setSelectedSource] = useState<LogSource | null>(null);
  const [parsedSources, setParsedSources] = useState<ParsedLogSource[]>([]);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [isUploading, setIsUploading] = useState(false);
  const [formData, setFormData] = useState<{
    name: string;
    description: string;
    sourceType: string;
    parserType: string;
    listenPort: number;
    sourceIp: string;
    tenantId: string;
    apiEndpoint: string;
    pollIntervalMinutes?: number;
    pollCredentials?: any;
  }>({
    name: "",
    description: "",
    sourceType: "syslog_udp",
    parserType: "auto",
    listenPort: 5514,
    sourceIp: "",
    tenantId: "",
    apiEndpoint: "",
    pollIntervalMinutes: 5,
    pollCredentials: null,
  });
  const [endpointValidation, setEndpointValidation] = useState<{
    ok: boolean; eventCount: number; sample: any[]; error?: string;
  } | null>(null);
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const { isSuperAdmin, isAdmin } = useRole();

  // ── Unknown-source re-attribution ───────────────────────────────────────────
  const { data: unknownCount } = useQuery<{ unknown: number; recoverable: number }>({
    queryKey: ['/api/siem/log-sources/unknown-count'],
    refetchInterval: 60_000,
  });
  const reattributeUnknown = useMutation({
    mutationFn: () => apiJson<{ scanned: number; reattributed: number; unresolved: number; remainingUnknown: number; capped: boolean; topSources: Array<{ source: string; count: number }> }>('/api/siem/log-sources/reattribute-unknown', 'POST', {}),
    onSuccess: (r) => {
      const top = (r.topSources ?? []).slice(0, 3).map((t) => `${t.source} (${t.count})`).join(", ");
      toast({
        title: `Re-attributed ${formatNumber(r.reattributed)} logs`,
        description: r.remainingUnknown > 0
          ? `${formatNumber(r.remainingUnknown)} still unknown${r.capped ? " — run again to continue" : " (no raw payload or unresolvable)"}.${top ? ` Top recovered: ${top}` : ""}`
          : `Every recoverable log now has a real source.${top ? ` Top recovered: ${top}` : ""}`,
      });
      queryClient.invalidateQueries({ queryKey: ['/api/siem/log-sources/unknown-count'] });
    },
    onError: (err: any) => {
      toast({ title: "Re-attribution failed", description: err?.message || "Unknown error", variant: "destructive" });
    },
  });

  // ── Platform API Sources ────────────────────────────────────────────────────
  const [platformDialogOpen, setPlatformDialogOpen] = useState(false);
  const [platformForm, setPlatformForm] = useState<Record<string, string>>({});
  const [platformFormPlatform, setPlatformFormPlatform] = useState<PlatformKey>("crowdstrike");
  const [platformEditingId, setPlatformEditingId] = useState<string | null>(null);
  const [platformTestResult, setPlatformTestResult] = useState<{ ok: boolean; msg: string } | null>(null);

  const { data: collectors = [], isLoading: collectorsLoading } = useQuery<EdrCollectorRow[]>({
    queryKey: ['/api/edr-collectors'],
  });

  const createCollectorMut = useMutation({
    mutationFn: (data: any) => apiJson('/api/edr-collectors', 'POST', data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['/api/edr-collectors'] });
      setPlatformDialogOpen(false);
      toast({ title: "Integration added", description: "Platform API source is now polling." });
    },
    onError: (err: any) => toast({ title: "Error", description: err?.message || "Failed to create integration.", variant: "destructive" }),
  });

  const updateCollectorMut = useMutation({
    mutationFn: ({ id, data }: { id: string; data: any }) => apiJson(`/api/edr-collectors/${id}`, 'PUT', data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['/api/edr-collectors'] });
      setPlatformDialogOpen(false);
      toast({ title: "Integration updated" });
    },
    onError: (err: any) => toast({ title: "Error", description: err?.message || "Failed to update integration.", variant: "destructive" }),
  });

  const deleteCollectorMut = useMutation({
    mutationFn: (id: string) => apiJson(`/api/edr-collectors/${id}`, 'DELETE'),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['/api/edr-collectors'] });
      toast({ title: "Integration removed" });
    },
    onError: (err: any) => toast({ title: "Error", description: err?.message || "Failed to remove integration.", variant: "destructive" }),
  });

  const toggleCollectorMut = useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) =>
      apiJson(`/api/edr-collectors/${id}`, 'PUT', { enabled }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['/api/edr-collectors'] }),
    onError: (err: any) => toast({ title: "Error", description: err?.message || "Failed to toggle.", variant: "destructive" }),
  });

  const pollCollectorMut = useMutation({
    mutationFn: (id: string) =>
      apiJson<{ success: boolean; ingested: number; message: string }>(`/api/edr-collectors/${id}/poll`, 'POST'),
    onSuccess: (data: any) => {
      queryClient.invalidateQueries({ queryKey: ['/api/edr-collectors'] });
      // The poll endpoint returns { eventsIngested, cursor } — not success/message —
      // so the old read reported "Poll failed" on every successful poll.
      const ingested = data?.ingested ?? data?.eventsIngested;
      const ok = typeof ingested === 'number' && ingested >= 0;
      toast({
        title: ok ? "Poll complete" : "Poll failed",
        description: ok ? `${ingested} event(s) ingested` : (data?.message || "Poll returned no result"),
        variant: ok ? "default" : "destructive",
      });
    },
    onError: (err: any) => toast({ title: "Poll failed", description: err?.message || "Could not poll.", variant: "destructive" }),
  });

  const testCollectorMut = useMutation({
    mutationFn: (id: string) =>
      apiJson<{ success: boolean; message: string }>(`/api/edr-collectors/${id}/test`, 'POST'),
    onSuccess: (data: any) => setPlatformTestResult({ ok: !!data?.success, msg: data?.message || "Connection successful" }),
    onError: (err: any) => setPlatformTestResult({ ok: false, msg: err?.message || "Connection test failed." }),
  });

  // Pre-save test — sends the in-progress form payload to the backend's
  // transient-test endpoint so operators can validate credentials BEFORE
  // saving a bad collector row.
  const testCollectorDraftMut = useMutation({
    mutationFn: (payload: any) =>
      apiJson<{ success: boolean; message: string }>('/api/edr-collectors/test', 'POST', payload),
    onSuccess: (data: any) => setPlatformTestResult({ ok: !!data?.success, msg: data?.message || "Connection successful" }),
    onError: (err: any) => setPlatformTestResult({ ok: false, msg: err?.message || "Connection test failed." }),
  });

  function buildPlatformPayload(): any {
    const meta = PLATFORM_API_META[platformFormPlatform];
    const extraConfig: Record<string, string> = {};
    for (const f of meta.fields) {
      if (f.extra) extraConfig[f.key] = platformForm[f.key] || "";
    }
    const payload: any = {
      name:         platformForm._name || meta.label,
      platform:     platformFormPlatform,
      extraConfig,
      pollInterval: parseInt(platformForm._pollInterval || "120") || 120,
    };
    // Only include credential / base-URL fields when the operator actually
    // entered a value. On EDIT the stored secrets come back redacted (blank), so
    // sending them as `null` overwrote client_id/secret/token with NULL and the
    // collector silently stopped authenticating. Omitting a blank field keeps the
    // existing value; a create flow always has these populated.
    if (platformForm.baseUrl)      payload.baseUrl      = platformForm.baseUrl;
    if (platformForm.clientId)     payload.clientId     = platformForm.clientId;
    if (platformForm.clientSecret) payload.clientSecret = platformForm.clientSecret;
    if (platformForm.apiToken)     payload.apiToken     = platformForm.apiToken;
    return payload;
  }

  function openPlatformCreate(pk: PlatformKey) {
    setPlatformFormPlatform(pk);
    setPlatformEditingId(null);
    setPlatformForm({ _name: PLATFORM_API_META[pk].label, _pollInterval: "120" });
    setPlatformTestResult(null);
    setPlatformDialogOpen(true);
  }

  function openPlatformEdit(c: EdrCollectorRow) {
    setPlatformFormPlatform(c.platform);
    setPlatformEditingId(c.id);
    const form: Record<string, string> = { _name: c.name, _pollInterval: String(c.pollInterval) };
    if (c.baseUrl) form.baseUrl = c.baseUrl;
    Object.entries(c.extraConfig || {}).forEach(([k, v]) => { form[k] = v; });
    setPlatformForm(form);
    setPlatformTestResult(null);
    setPlatformDialogOpen(true);
  }

  function submitPlatformForm() {
    const payload = buildPlatformPayload();
    if (platformEditingId) {
      updateCollectorMut.mutate({ id: platformEditingId, data: payload });
    } else {
      createCollectorMut.mutate(payload);
    }
  }

  const { data: tenants = [] } = useQuery<{ id: string; name: string }[]>({
    queryKey: ['/api/tenants'],
    enabled: isSuperAdmin,
  });

  // The search goes to the server: /api/siem/log-sources takes ?search (name
  // and description) and answers its newest 500, so a browser-side filter
  // over that page could not find an older source. The term is debounced; the
  // previous rows stay while the next search loads.
  const [debouncedSourceSearch, setDebouncedSourceSearch] = useState("");
  useEffect(() => {
    const t = setTimeout(() => setDebouncedSourceSearch(searchQuery.trim()), 300);
    return () => clearTimeout(t);
  }, [searchQuery]);
  const { data: sources = [], isLoading, isError: sourcesError } = useQuery<LogSource[]>({
    queryKey: ['/api/siem/log-sources', debouncedSourceSearch],
    queryFn: () => apiJson<LogSource[]>(`/api/siem/log-sources${debouncedSourceSearch ? `?search=${encodeURIComponent(debouncedSourceSearch)}` : ""}`),
    placeholderData: (prev) => prev,
  });

  // These tiles are estate-wide and must NOT be folded over `sources` — that
  // list caps at 500 (createdAt DESC), so "Total Sources" topped out at 500 and
  // "Total Events" summed only the 500 newest sources' lifetime counters.
  const { data: sourceStats } = useQuery<{ total: number; active: number; totalEvents: number }>({
    queryKey: ['/api/siem/log-sources/stats'],
  });

  const createMutation = useMutation({
    mutationFn: async (data: any) => {
      return apiJson('/api/siem/log-sources', 'POST', data);
    },
    onSuccess: (data: any) => {
      queryClient.invalidateQueries({ queryKey: ['/api/siem/log-sources'] });
      // A distinct query key (['/api/siem/log-sources/stats']) feeds the
      // Total Sources / Active / Total Events cards above the table — the
      // /log-sources invalidation above does not cover it (TanStack Query
      // matches by key-array equality, not URL prefix), so each mutation
      // that changes the source set or its counters needs its own call.
      void queryClient.invalidateQueries({ queryKey: ['/api/siem/log-sources/stats'] });
      setIsCreateOpen(false);
      resetForm();
      if (data?.webhookToken) {
        setNewSourceToken({ name: data.name, token: data.webhookToken, id: data.id, sourceType: data.sourceType });
      } else {
        toast({ title: "Source created", description: "Log source has been created." });
      }
    },
    onError: (err: any) => {
      toast({ title: "Error", description: err?.message || "Failed to create log source.", variant: "destructive" });
    }
  });

  const updateMutation = useMutation({
    mutationFn: async ({ id, data }: { id: string; data: any }) => {
      return apiJson(`/api/siem/log-sources/${id}`, 'PATCH', data);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['/api/siem/log-sources'] });
      void queryClient.invalidateQueries({ queryKey: ['/api/siem/log-sources/stats'] });
      toast({ title: "Source updated", description: "Log source has been updated." });
      setSelectedSource(null);
    },
    onError: (err: any) => {
      toast({ title: "Error", description: err?.message || "Failed to update log source.", variant: "destructive" });
    }
  });

  const deleteMutation = useMutation({
    mutationFn: async (id: string) => {
      return apiJson(`/api/siem/log-sources/${id}`, 'DELETE');
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['/api/siem/log-sources'] });
      void queryClient.invalidateQueries({ queryKey: ['/api/siem/log-sources/stats'] });
      toast({ title: "Source deleted", description: "Log source has been deleted." });
    },
    onError: (err: any) => {
      toast({ title: "Error", description: err?.message || "Failed to delete log source.", variant: "destructive" });
    }
  });

  const statusMutation = useMutation({
    mutationFn: async ({ id, status }: { id: string; status: string }) => {
      return apiJson(`/api/siem/log-sources/${id}`, 'PATCH', { status });
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['/api/siem/log-sources'] });
      void queryClient.invalidateQueries({ queryKey: ['/api/siem/log-sources/stats'] });
    },
    onError: (err: any) => {
      toast({ title: "Error", description: err?.message || "Failed to update log source status.", variant: "destructive" });
    }
  });

  const testMutation = useMutation({
    mutationFn: async (id: string) =>
      apiJson<{
        success: boolean;
        mode?: 'cloud_api' | 'synthetic';
        accepted?: number;
        latencyMs?: number;
        eventCount?: number;
        message: string;
      }>(`/api/siem/log-sources/${id}/test`, 'POST'),
    onSuccess: (data) => {
      // Server returns mode=cloud_api for real-endpoint probes and
      // mode=synthetic for push-based sources that just enqueue a fake
      // event. Title and variant reflect what was actually tested.
      const isCloud = data.mode === 'cloud_api';
      const title = data.success
        ? (isCloud
            ? `Source reachable (${data.eventCount ?? 0} event${data.eventCount === 1 ? '' : 's'} in ${data.latencyMs ?? '?'}ms)`
            : "Test event sent")
        : (isCloud ? "Test connection failed" : "Test event dropped");
      toast({
        title,
        description: data.message,
        variant: data.success ? "default" : "destructive",
      });
      // The source test may update its exact source's liveness and counters.
      // Refresh the card immediately so a successful verification is visible.
      queryClient.invalidateQueries({ queryKey: ['/api/siem/log-sources'] });
      // A successful synthetic test increments eventsReceived and can flip
      // status to active server-side (see /log-sources/:id/test) — both feed
      // the estate-wide stats cards, on a distinct query key from the above.
      void queryClient.invalidateQueries({ queryKey: ['/api/siem/log-sources/stats'] });
    },
    onError: (err: any) => {
      toast({ title: "Test failed", description: err?.message || "Unknown error", variant: "destructive" });
    },
  });

  const rotateTokenMutation = useMutation({
    mutationFn: async (id: string) =>
      apiJson<{ token: string }>(`/api/siem/log-sources/${id}/rotate-token`, 'POST'),
    // The server has already invalidated the old token and stored only a hash of
    // the new one, so this response is the ONLY time the plaintext exists
    // anywhere. `void copyText(...)` discarded a Promise<boolean> that returns
    // false whenever both clipboard paths fail — notably on the plain-HTTP
    // on-prem deployments copyText exists to support — and the toast claimed the
    // token was copied regardless. An administrator following that message would
    // paste nothing, having already broken the integration, with no way back
    // except another rotation.
    //
    // So: await the result, and only claim success when it is true. On failure
    // the token is surfaced in a dialog that cannot be dismissed by accident,
    // because closing it loses the credential permanently.
    onSuccess: async (data) => {
      queryClient.invalidateQueries({ queryKey: ['/api/siem/log-sources'] });
      const copied = await copyText(data.token);
      if (copied) {
        toast({ title: "Token rotated", description: "New API token copied to clipboard. Update any integrations using the old token." });
        return;
      }
      setUncopiedToken(data.token);
    },
    onError: (err: any) => {
      toast({ title: "Rotation failed", description: err?.message || "Unknown error", variant: "destructive" });
    },
  });

  const pollNowMutation = useMutation({
    mutationFn: async (id: string) =>
      apiJson<{ success: boolean; ingested: number; message: string }>(`/api/siem/log-sources/${id}/poll-now`, 'POST'),
    onSuccess: (data) => {
      queryClient.invalidateQueries({ queryKey: ['/api/siem/log-sources'] });
      // pollSourceById ingests events into eventsReceived, which the
      // estate-wide Total Events card reads from a distinct query key.
      void queryClient.invalidateQueries({ queryKey: ['/api/siem/log-sources/stats'] });
      toast({
        title: data.success ? "Poll complete" : "Poll failed",
        description: data.message,
        variant: data.success ? "default" : "destructive",
      });
    },
    onError: (err: any) => {
      toast({ title: "Poll failed", description: err?.message || "Could not poll source", variant: "destructive" });
    },
  });

  const validateEndpointMutation = useMutation({
    mutationFn: async (config: { apiEndpoint: string; pollCredentials?: any; eventsPath?: string; timestampField?: string; messageField?: string }) =>
      apiJson<{ ok: boolean; eventCount: number; sample: any[]; error?: string }>(
        '/api/siem/log-sources/validate-endpoint', 'POST', config
      ),
    onSuccess: (data) => {
      setEndpointValidation(data);
    },
    onError: (err: any) => {
      setEndpointValidation({ ok: false, eventCount: 0, sample: [], error: err?.message || "Validation failed" });
    },
  });

  const bulkCreateMutation = useMutation({
    mutationFn: async (sources: any[]) => {
      const results = await Promise.allSettled(
        sources.map(source => apiJson('/api/siem/log-sources', 'POST', source))
      );
      const succeeded = results.filter(r => r.status === 'fulfilled').length;
      const failed = results.filter(r => r.status === 'rejected').length;
      return { succeeded, failed };
    },
    onSuccess: (data) => {
      queryClient.invalidateQueries({ queryKey: ['/api/siem/log-sources'] });
      void queryClient.invalidateQueries({ queryKey: ['/api/siem/log-sources/stats'] });
      toast({
        title: "Bulk Import Complete",
        description: `Successfully created ${data.succeeded} log source(s)${data.failed > 0 ? `. ${data.failed} failed.` : '.'}`
      });
      setIsBulkUploadOpen(false);
      setParsedSources([]);
    },
    onError: (err: any) => {
      toast({ title: "Error", description: err?.message || "Failed to import log sources.", variant: "destructive" });
    }
  });

  const parseCSV = (content: string): ParsedLogSource[] => {
    const lines = content.trim().split('\n').filter(l => l.trim());
    if (lines.length < 2) return [];

    // Parse header to support any column order
    const header = parseCSVLine(lines[0]).map(h => h.toLowerCase().replace(/\s+/g, ''));

    return lines.slice(1).map((line, index) => {
      const values = parseCSVLine(line);
      const col = (key: string) => (values[header.indexOf(key)] || '').trim();

      const name        = col('name');
      const description = col('description');
      const sourceType  = col('sourcetype');
      const parserType    = col('parsertype');
      const listenPortStr = col('listenport');
      const sourceIp      = col('sourceip');
      const hostname      = col('hostname');
      const cveIds        = col('cveids');
      const assetGroup    = col('assetgroup');

      const errors: string[] = [];
      if (!name) errors.push('Name is required');
      if (!sourceType || !VALID_SOURCE_TYPES.includes(sourceType.toLowerCase())) {
        errors.push(`Invalid sourceType. Must be one of: ${VALID_SOURCE_TYPES.join(', ')}`);
      }
      if (parserType && !VALID_PARSER_TYPES.includes(parserType.toLowerCase())) {
        errors.push(`Invalid parserType. Must be one of: ${VALID_PARSER_TYPES.join(', ')}`);
      }
      // The template documents sourceIp as "Device IP address or CIDR". Flag a bad
      // one here so the preview shows the offending row, not just a failed import:
      // the server rejects it either way, but the operator needs to see which row.
      if (sourceIp && !isIpOrCidr(sourceIp)) {
        errors.push(`Invalid sourceIp "${sourceIp}" — ${IP_OR_CIDR_MESSAGE}`);
      }

      const listenPort = listenPortStr ? (parseInt(listenPortStr) || undefined) : undefined;

      // Build enriched description from optional metadata columns
      const descParts: string[] = [];
      if (description) descParts.push(description);
      if (hostname) descParts.push(`Host: ${hostname}`);
      if (assetGroup) descParts.push(`Group: ${assetGroup}`);
      if (cveIds) descParts.push(`CVEs: ${cveIds}`);

      return {
        name: name || `Row ${index + 2}`,
        description: descParts.join(' | '),
        sourceType: VALID_SOURCE_TYPES.includes(sourceType?.toLowerCase()) ? sourceType.toLowerCase() : 'syslog_udp',
        parserType: parserType?.toLowerCase() || 'auto',
        listenPort,
        sourceIp: sourceIp || undefined,
        hostname: hostname || undefined,
        cveIds: cveIds || undefined,
        assetGroup: assetGroup || undefined,
        isValid: errors.length === 0,
        errors,
      };
    });
  };


  const onDropCSV = useCallback((acceptedFiles: File[]) => {
    const file = acceptedFiles[0];
    if (!file) return;
    
    setUploadError(null);
    setIsUploading(true);
    
    const reader = new FileReader();
    reader.onload = (e) => {
      try {
        const content = e.target?.result as string;
        const parsed = parseCSV(content);
        if (parsed.length === 0) {
          setUploadError('No valid data found in CSV file. Make sure it has a header row and at least one data row.');
        } else {
          setParsedSources(parsed);
        }
      } catch (err) {
        setUploadError('Failed to parse CSV file. Please check the format.');
      }
      setIsUploading(false);
    };
    reader.onerror = () => {
      setUploadError('Failed to read file.');
      setIsUploading(false);
    };
    reader.readAsText(file);
  }, []);

  const { getRootProps: getCsvRootProps, getInputProps: getCsvInputProps, isDragActive: isCsvDragActive } = useDropzone({
    onDrop: onDropCSV,
    accept: { 'text/csv': ['.csv'] },
    maxFiles: 1
  });

  const downloadTemplate = (content: string, filename: string) => {
    const blob = new Blob([content], { type: 'text/csv' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleBulkImport = () => {
    const validSources = parsedSources.filter(s => s.isValid);
    if (validSources.length === 0) {
      toast({ title: "Error", description: "No valid sources to import.", variant: "destructive" });
      return;
    }
    bulkCreateMutation.mutate(validSources.map(s => ({
      name: s.name,
      description: s.description,
      sourceType: s.sourceType,
      parserType: s.parserType,
      listenPort: s.listenPort,
      sourceIp: s.sourceIp || undefined,
    })));
  };

  const resetForm = () => {
    setFormData({
      name: "",
      description: "",
      sourceType: "syslog_udp",
      parserType: "auto",
      listenPort: 5514,
      sourceIp: "",
      tenantId: "",
      apiEndpoint: "",
      pollIntervalMinutes: 5,
      pollCredentials: null,
    });
  };

  // The server did the searching (name and description); these are its rows.
  const filteredSources = sources;

  // Counted server-side (see sourceStats above); deliberately not recomputed
  // from the capped `sources` array.
  const activeSources = sourceStats?.active;
  const totalEvents = sourceStats?.totalEvents;

  return (
    <RoleGuard minimum="analyst" fallback="page">
    <div>
      <SIEMNavigation title="Log Sources" />
      
      <PageContainer wide>
          <div className="flex items-center justify-between mb-6">
            <div>
              <h1 className="text-2xl font-semibold text-foreground" data-testid="page-title">
                Log Sources
              </h1>
              <p className="text-sm text-muted-foreground">
                Configure syslog, webhook, and API log ingestion sources
              </p>
            </div>
            <div className="flex gap-2">
              <Button variant="outline" onClick={() => queryClient.invalidateQueries({ queryKey: ['/api/siem/log-sources'] })}>
                <RefreshCw className="h-4 w-4 mr-2" />
                Refresh
              </Button>
              <Button variant="outline" onClick={() => setGuideOpen(true)} data-testid="btn-activation-guide" title="Where this install listens, with copy-paste configuration for each transport">
                <Cable className="h-4 w-4 mr-2" />
                How to send logs
              </Button>
              <Button variant="outline" onClick={() => setIsBulkUploadOpen(true)} data-testid="btn-bulk-import">
                <Upload className="h-4 w-4 mr-2" />
                Bulk Import
              </Button>
              <Button onClick={() => setIsCreateOpen(true)} data-testid="btn-create-source">
                <Plus className="h-4 w-4 mr-2" />
                Add Source
              </Button>
            </div>
          </div>

          {/* Every endpoint URL on this page is for something else to call, so
              say up front when this browser's address is not one of those. */}
          <div className="mb-6"><ExternalAddressNotice address={externalAddress} /></div>

          {/* Stored rows whose source is the literal 'unknown' are recoverable:
              a background sweeper re-runs them through the current identity
              chain a small batch at a time (deliberately slow — it must never
              compete with live ingest), and an admin can run a larger pass now. */}
          {(unknownCount?.recoverable ?? 0) > 0 && (
            <Card className="mb-6 border-amber-500/40" data-testid="card-unknown-sources">
              <CardContent className="pt-6 flex items-center justify-between gap-4">
                <div>
                  <p className="text-sm font-medium text-foreground">
                    {formatNumber(unknownCount!.unknown)} stored logs have an unknown source
                    {" — "}{formatNumber(unknownCount!.recoverable)} can be re-attributed from their raw payload
                  </p>
                  <p className="text-xs text-muted-foreground mt-1">
                    A background process is re-running them gradually. {isAdmin ? "Run a larger pass now, or let it finish on its own." : "They will be re-attributed automatically."}
                  </p>
                </div>
                {isAdmin && (
                  <Button
                    variant="outline"
                    disabled={reattributeUnknown.isPending}
                    onClick={() => reattributeUnknown.mutate()}
                    data-testid="btn-reattribute-unknown"
                  >
                    <RefreshCw className={`h-4 w-4 mr-2 ${reattributeUnknown.isPending ? "animate-spin" : ""}`} />
                    {reattributeUnknown.isPending ? "Re-attributing…" : "Re-attribute now"}
                  </Button>
                )}
              </CardContent>
            </Card>
          )}

          <div className="grid grid-cols-3 gap-4 mb-6">
            <Card>
              <CardContent className="pt-6">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm font-medium text-muted-foreground">Total Sources</p>
                    <p className="text-3xl font-bold text-blue-600">{sourceStats?.total ?? "—"}</p>
                  </div>
                  <Server className="h-8 w-8 text-blue-500" />
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="pt-6">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm font-medium text-muted-foreground">Active Sources</p>
                    <p className="text-3xl font-bold text-green-600">{activeSources ?? "—"}</p>
                  </div>
                  <CheckCircle className="h-8 w-8 text-green-500" />
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="pt-6">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm font-medium text-muted-foreground">Total Events</p>
                    <p className="text-3xl font-bold text-purple-600">{totalEvents === undefined ? "—" : formatNumber(totalEvents)}</p>
                  </div>
                  <Wifi className="h-8 w-8 text-purple-500" />
                </div>
              </CardContent>
            </Card>
          </div>

          <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-4">
            <TabsList className="h-auto flex-wrap">
              <TabsTrigger value="sources">Log Sources ({sources.length})</TabsTrigger>
              <TabsTrigger value="add" data-testid="tab-add-source">Add a source</TabsTrigger>
              <TabsTrigger value="platform-api" className="gap-1">
                <Shield className="h-3.5 w-3.5" />
                Platform API Sources{(collectors as EdrCollectorRow[]).length > 0 ? ` (${(collectors as EdrCollectorRow[]).length})` : ""}
              </TabsTrigger>
              <TabsTrigger value="forwarders" className="gap-1">
                <Radio className="h-3.5 w-3.5" />
                Forwarders
              </TabsTrigger>
              <TabsTrigger value="custom-parsers">Custom Parsers</TabsTrigger>
              <TabsTrigger value="parse-health">Parse Health</TabsTrigger>
              <TabsTrigger value="gate" data-testid="tab-gate">Stored &amp; Dropped</TabsTrigger>
              {isAdmin && <TabsTrigger value="test-logs" data-testid="tab-test-logs">Test logs</TabsTrigger>}
            </TabsList>

            {isAdmin && (
              <TabsContent value="test-logs" className="space-y-4">
                <Suspense fallback={<Loader2 className="h-5 w-5 animate-spin" />}>
                  <LogSimulatorTab />
                </Suspense>
              </TabsContent>
            )}

            <TabsContent value="add" className="space-y-4">
              <AddSourceGuide />
            </TabsContent>

            <TabsContent value="sources" className="space-y-4">
              <SourceStatusCard />

          <Card className="mb-6">
            <CardContent className="pt-6">
              <div className="relative">
                <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 h-4 w-4 text-muted-foreground" />
                <Input
                  placeholder="Search log sources..."
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  className="pl-10"
                  data-testid="input-search"
                />
              </div>
            </CardContent>
          </Card>

          <Card data-testid="card-sources-list">
            <CardHeader>
              <CardTitle>Log Ingestion Sources ({filteredSources.length})</CardTitle>
              <CardDescription>Configure and manage log collection from various sources</CardDescription>
            </CardHeader>
            <CardContent>
              {isLoading ? (
                <div className="flex items-center justify-center py-12">
                  <Loader2 className="h-8 w-8 animate-spin text-muted-foreground" />
                </div>
              ) : sourcesError ? (
                <div className="text-center py-12 text-red-500">
                  <p>Failed to load log sources. Please refresh the page.</p>
                </div>
              ) : filteredSources.length === 0 ? (
                <div className="text-center py-12 text-muted-foreground">
                  <Server className="h-12 w-12 mx-auto mb-4 text-muted-foreground" />
                  {searchQuery ? (
                    <p>No log sources match &quot;{searchQuery}&quot;</p>
                  ) : (
                    <>
                      <p>No log sources configured</p>
                      <Button className="mt-4" onClick={() => setIsCreateOpen(true)}>
                        <Plus className="h-4 w-4 mr-2" />
                        Add First Source
                      </Button>
                    </>
                  )}
                </div>
              ) : (
                <div className="space-y-3">
                  {filteredSources.map((source: LogSource) => {
                    const ProtocolIcon = sourceTypeIcons[source.sourceType] || Server;
                    return (
                      <div
                        key={source.id}
                        className="border rounded-lg p-4 hover:bg-muted/50 transition-colors"
                        data-testid={`source-row-${source.id}`}
                      >
                        <div className="flex items-start justify-between">
                          <div className="flex items-start gap-4 flex-1">
                            <div className="p-2 bg-muted rounded-lg">
                              <ProtocolIcon className="h-6 w-6 text-muted-foreground" />
                            </div>
                            <div className="flex-1">
                              <div className="flex items-center gap-2 mb-1 flex-wrap">
                                <HealthDot source={source} />
                                <span className="font-medium text-foreground">{source.name}</span>
                                <Badge className={statusColors[source.status]}>{source.status}</Badge>
                                <Badge variant="secondary">{SOURCE_TYPE_LABELS[source.sourceType] ?? source.sourceType}</Badge>
                                {isSuperAdmin && source.tenantId && (
                                  <Badge variant="outline" className="text-xs font-mono">
                                    {(tenants as any[]).find((t: any) => t.id === source.tenantId)?.name ?? source.tenantId.slice(0, 8)}
                                  </Badge>
                                )}
                              </div>
                              {source.description && (
                                <p className="text-sm text-muted-foreground mb-2">{source.description}</p>
                              )}
                              <div className="flex items-center gap-4 text-xs text-muted-foreground">
                                <span>Events: {formatNumber((source.eventsReceived || 0))}</span>
                                {source.eventsPerSecond != null && (
                                  <span className="text-blue-500 dark:text-blue-400 font-medium">{source.eventsPerSecond} EPS</span>
                                )}
                                {source.lastEventAt && !isNaN(new Date(source.lastEventAt).getTime()) ? (
                                  <span>Last event: {formatDateTime(source.lastEventAt)}</span>
                                ) : (
                                  <span className="text-amber-700 dark:text-amber-300" data-testid={`waiting-first-event-${source.id}`} title="This source is configured but nothing has arrived from it yet">
                                    Waiting for first event…
                                  </span>
                                )}
                                {source.listenPort && (
                                  <span title="Shared syslog listener port">Port: {source.listenPort}</span>
                                )}
                                {source.sourceIp && (
                                  <span className="font-mono">{source.sourceIp}</span>
                                )}
                                {source.parserType && source.parserType !== 'auto' && (
                                  <span>Parser: {PARSER_TYPE_LABELS[source.parserType] ?? source.parserType}</span>
                                )}
                                {source.errorCount > 0 && (
                                  <span className="text-red-500">Errors: {source.errorCount}</span>
                                )}
                              </div>
                              {source.sourceType === 'cloud_api' && source.apiEndpoint && (
                                <div className="flex items-center gap-2 mt-1 text-xs text-muted-foreground">
                                  <span>
                                    {source.lastPolledAt && !isNaN(new Date(source.lastPolledAt).getTime())
                                      ? `Last polled: ${formatDateTime(source.lastPolledAt)}`
                                      : "Not yet polled"}
                                  </span>
                                  {source.pollIntervalMinutes && (
                                    <span>· Every {source.pollIntervalMinutes}m</span>
                                  )}
                                </div>
                              )}
                              {source.sourceType === 'webhook' && (
                                <div className="flex items-center gap-2 mt-1">
                                  <code className="text-xs bg-muted px-2 py-0.5 rounded font-mono">
                                    POST {externalOrigin}/api/siem/log-sources/{source.id}/webhook
                                  </code>
                                  <button
                                    className="text-muted-foreground hover:text-foreground"
                                    title="Copy webhook URL"
                                    onClick={async () => {
                                      if (await copyText(`${externalOrigin}/api/siem/log-sources/${source.id}/webhook`)) {
                                        toast({ title: "Copied", description: "Webhook URL copied to clipboard" });
                                      } else {
                                        toast({ title: "Copy failed", description: "Could not copy the webhook URL", variant: "destructive" });
                                      }
                                    }}
                                  >
                                    <Copy className="h-3 w-3" />
                                  </button>
                                </div>
                              )}
                              {source.lastError && (
                                <p className="text-xs text-red-500 mt-1">{source.lastError}</p>
                              )}
                            </div>
                          </div>
                          <div className="flex items-center gap-2">
                            {source.status === 'active' ? (
                              <Button
                                size="sm"
                                variant="outline"
                                onClick={() => statusMutation.mutate({ id: source.id, status: 'paused' })}
                                data-testid={`btn-pause-${source.id}`}
                                aria-label={`Pause ${source.name}`}
                                title={`Pause ${source.name}`}
                               disabled={statusMutation.isPending && statusMutation.variables?.id === source.id}>
                                <Pause className="h-4 w-4" />
                              </Button>
                            ) : source.status === 'paused' ? (
                              <Button
                                size="sm"
                                variant="outline"
                                onClick={() => statusMutation.mutate({ id: source.id, status: 'active' })}
                                data-testid={`btn-resume-${source.id}`}
                                aria-label={`Resume ${source.name}`}
                                title={`Resume ${source.name}`}
                               disabled={statusMutation.isPending && statusMutation.variables?.id === source.id}>
                                <Play className="h-4 w-4" />
                              </Button>
                            ) : null}
                            <Button
                              size="sm"
                              variant="outline"
                              className="text-cyan-600 hover:text-cyan-800 dark:text-cyan-400 dark:hover:text-cyan-200"
                              title="Send test event to verify ingestion pipeline"
                              onClick={() => testMutation.mutate(source.id)}
                              disabled={testMutation.isPending && testMutation.variables === source.id}
                              data-testid={`btn-test-${source.id}`}
                            >
                              {testMutation.isPending && testMutation.variables === source.id ? (
                                <Loader2 className="h-4 w-4 animate-spin" />
                              ) : (
                                <CheckCircle className="h-4 w-4" />
                              )}
                            </Button>
                            {source.sourceType === 'cloud_api' && (
                              <Button
                                size="sm"
                                variant="ghost"
                                className="text-indigo-600 hover:text-indigo-800 dark:text-indigo-400 dark:hover:text-indigo-200"
                                title={!isAdmin ? "Poll Now requires admin role." : "Poll Now — immediately fetch new events from this cloud API source"}
                                onClick={() => pollNowMutation.mutate(source.id)}
                                disabled={(pollNowMutation.isPending && pollNowMutation.variables === source.id) || !isAdmin}
                                data-testid={`btn-poll-${source.id}`}
                              >
                                {pollNowMutation.isPending && pollNowMutation.variables === source.id ? (
                                  <Loader2 className="h-4 w-4 animate-spin" />
                                ) : (
                                  <Download className="h-4 w-4" />
                                )}
                              </Button>
                            )}
                            {['webhook', 'cloud_api', 'agent', 'beats', 'kafka'].includes(source.sourceType) && (
                              <Button
                                size="sm"
                                variant="ghost"
                                className="text-yellow-600 hover:text-yellow-800 dark:text-yellow-400 dark:hover:text-yellow-200"
                                title="Rotate API token (copies new token to clipboard)"
                                onClick={() => {
                                  if (confirm('Rotate the API token? The old token will stop working immediately.')) {
                                    rotateTokenMutation.mutate(source.id);
                                  }
                                }}
                                disabled={rotateTokenMutation.isPending && rotateTokenMutation.variables === source.id}
                                data-testid={`btn-rotate-${source.id}`}
                              >
                                <RefreshCw className="h-4 w-4" />
                              </Button>
                            )}
                            <Button
                              size="sm"
                              variant="ghost"
                              onClick={() => {
                                setSelectedSource(source);
                                setFormData({
                                  name: source.name,
                                  description: source.description || "",
                                  sourceType: source.sourceType,
                                  parserType: (source as any).parserType || "auto",
                                  listenPort: (source as any).listenPort || 5514,
                                  sourceIp: (source as any).sourceIp || "",
                                  tenantId: source.tenantId || "",
                                  apiEndpoint: (source as any).apiEndpoint || "",
                                  pollIntervalMinutes: (source as any).pollIntervalMinutes || 5,
                                  pollCredentials: null, // never pre-fill credentials in UI
                                });
                              }}
                              data-testid={`btn-edit-${source.id}`}
                              aria-label={`Edit ${source.name}`}
                              title={`Edit ${source.name}`}
                            >
                              <Edit className="h-4 w-4" />
                            </Button>
                            <Button
                              size="sm"
                              variant="ghost"
                              className="text-red-500 hover:text-red-700"
                              onClick={() => {
                                if (confirm('Are you sure you want to delete this source?')) {
                                  deleteMutation.mutate(source.id);
                                }
                              }}
                              data-testid={`btn-delete-${source.id}`}
                              aria-label={`Delete ${source.name}`}
                              title={`Delete ${source.name}`}
                             disabled={deleteMutation.isPending && deleteMutation.variables === source.id}>
                              <Trash2 className="h-4 w-4" />
                            </Button>
                          </div>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </CardContent>
          </Card>

            </TabsContent>

            <TabsContent value="platform-api" className="space-y-6">
              {/* Configured integrations */}
              {(collectors as EdrCollectorRow[]).length > 0 && (
                <Card>
                  <CardHeader>
                    <CardTitle className="text-base flex items-center gap-2">
                      <CheckCircle2 className="h-4 w-4 text-green-500" />
                      Configured Integrations ({(collectors as EdrCollectorRow[]).length})
                    </CardTitle>
                    <CardDescription>Active platform API pull integrations for this tenant</CardDescription>
                  </CardHeader>
                  <CardContent className="space-y-3">
                    {collectorsLoading ? (
                      <div className="flex justify-center py-4"><Loader2 className="h-5 w-5 animate-spin" /></div>
                    ) : (
                      (collectors as EdrCollectorRow[]).map((c) => {
                        const meta = PLATFORM_API_META[c.platform] || { label: c.platform, color: "text-muted-foreground", authNote: "" };
                        return (
                          <div key={c.id} className="border rounded-lg p-4 flex items-center justify-between gap-4">
                            <div className="flex items-center gap-3 flex-1 min-w-0">
                              <Plug className={`h-5 w-5 shrink-0 ${meta.color}`} />
                              <div className="min-w-0">
                                <div className="flex items-center gap-2 flex-wrap">
                                  <span className="font-medium text-sm">{c.name}</span>
                                  <Badge variant="outline" className={`text-xs ${meta.color}`}>{meta.label}</Badge>
                                  <Badge variant={c.enabled ? "default" : "secondary"} className="text-xs">
                                    {c.enabled ? "enabled" : "paused"}
                                  </Badge>
                                </div>
                                <div className="flex items-center gap-3 mt-0.5 text-xs text-muted-foreground flex-wrap">
                                  <span className="flex items-center gap-1"><Clock className="h-3 w-3" />Every {Math.round(c.pollInterval / 60)}m</span>
                                  {c.lastPolledAt && <span>Last poll: {formatDateTime(c.lastPolledAt)}</span>}
                                  {c.eventsCollected > 0 && <span className="flex items-center gap-1"><Activity className="h-3 w-3 text-blue-400" />{formatNumber(c.eventsCollected)} events</span>}
                                  {c.lastError && <span className="text-red-500 truncate max-w-xs">{c.lastError}</span>}
                                </div>
                              </div>
                            </div>
                            <div className="flex items-center gap-2 shrink-0">
                              <Switch
                                checked={c.enabled}
                                onCheckedChange={(v) => toggleCollectorMut.mutate({ id: c.id, enabled: v })}
                                title={c.enabled ? "Pause polling" : "Resume polling"}
                              />
                              <Button
                                size="sm" variant="outline"
                                title="Poll now — fetch events immediately"
                                onClick={() => pollCollectorMut.mutate(c.id)}
                                disabled={pollCollectorMut.isPending}
                              >
                                {pollCollectorMut.isPending ? <Loader2 className="h-4 w-4 animate-spin" /> : <Download className="h-4 w-4" />}
                              </Button>
                              <Button size="sm" variant="ghost" onClick={() => openPlatformEdit(c)} aria-label="Edit collector" title="Edit collector">
                                <Edit className="h-4 w-4" />
                              </Button>
                              <Button
                                size="sm" variant="ghost"
                                className="text-red-500 hover:text-red-700"
                                onClick={() => { if (confirm(`Remove ${c.name}?`)) deleteCollectorMut.mutate(c.id); }}
                                aria-label="Remove collector"
                                title="Remove collector"
                              >
                                <Trash2 className="h-4 w-4" />
                              </Button>
                            </div>
                          </div>
                        );
                      })
                    )}
                  </CardContent>
                </Card>
              )}

              {/* Available platforms grid */}
              <Card>
                <CardHeader>
                  <CardTitle className="text-base">Available Platform Integrations</CardTitle>
                  <CardDescription>
                    Connect directly to these security platforms using their native APIs. Each integration uses platform-specific authentication (OAuth2, HMAC, API keys) rather than generic HTTP polling.
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-3">
                    {ALL_PLATFORM_KEYS.map((pk) => {
                      const meta = PLATFORM_API_META[pk];
                      const configured = (collectors as EdrCollectorRow[]).filter(c => c.platform === pk);
                      return (
                        <div
                          key={pk}
                          className="border rounded-lg p-3 flex flex-col gap-2 hover:bg-muted/40 transition-colors"
                        >
                          <div className="flex items-start justify-between gap-1">
                            <div>
                              <p className={`font-medium text-sm ${meta.color}`}>{meta.label}</p>
                              <p className="text-xs text-muted-foreground mt-0.5">{meta.authNote}</p>
                            </div>
                            {configured.length > 0 && (
                              <Badge variant="secondary" className="text-xs shrink-0">{configured.length}</Badge>
                            )}
                          </div>
                          <Button
                            size="sm"
                            variant={configured.length > 0 ? "outline" : "default"}
                            className="w-full mt-auto"
                            onClick={() => openPlatformCreate(pk)}
                          >
                            <Plus className="h-3.5 w-3.5 mr-1" />
                            {configured.length > 0 ? "Add Another" : "Configure"}
                          </Button>
                        </div>
                      );
                    })}
                  </div>
                </CardContent>
              </Card>
            </TabsContent>

            <TabsContent value="forwarders">
              <ForwardersPanel />
            </TabsContent>

            <TabsContent value="custom-parsers">
              <CustomParsersSection />
            </TabsContent>

            <TabsContent value="parse-health" className="space-y-4">
              <ParseHealthSection />
              <SourceClocksCard />
            </TabsContent>

            <TabsContent value="gate" className="space-y-4">
              <IngestLedgerCard />
              <GateVerdictsSection />
            </TabsContent>
          </Tabs>

      {/*
        Token recovery. Reached only when the rotation SUCCEEDED and the copy
        did not, which means the old token is already dead and this string is the
        only surviving copy of its replacement. onOpenChange is deliberately not
        wired: an outside click or Escape must not discard a credential the user
        cannot get back. The single explicit close is the acknowledgement below.
      */}
      <Dialog open={!!uncopiedToken}>
        <DialogContent className="max-w-lg" onInteractOutside={(e) => e.preventDefault()} onEscapeKeyDown={(e) => e.preventDefault()}>
          <DialogHeader>
            <DialogTitle className="text-amber-500">Copy this token now — it will not be shown again</DialogTitle>
            <DialogDescription>
              The token was rotated successfully, but it could not be copied to your clipboard
              (this happens on plain-HTTP origins and when the browser denies clipboard access).
              <strong className="block mt-2 text-amber-500">
                The previous token has already been revoked. Any integration still using it is failing now.
              </strong>
            </DialogDescription>
          </DialogHeader>
          <div className="rounded border border-sidebar-border bg-sidebar p-3">
            <code className="block break-all select-all font-mono text-sm text-sidebar-foreground" data-testid="uncopied-token">
              {uncopiedToken}
            </code>
          </div>
          {retryCopyFailed && (
            <p className="text-xs text-amber-500">
              Still could not reach the clipboard. Select the text above manually, or download it.
            </p>
          )}
          <DialogFooter className="gap-2">
            <Button
              variant="outline"
              onClick={async () => {
                const okCopy = uncopiedToken ? await copyText(uncopiedToken) : false;
                if (okCopy) {
                  setRetryCopyFailed(false);
                  setUncopiedToken(null);
                  toast({ title: "Token copied", description: "Update any integrations using the old token." });
                } else {
                  setRetryCopyFailed(true);
                }
              }}
            >
              Copy again
            </Button>
            <Button
              variant="outline"
              onClick={() => {
                if (!uncopiedToken) return;
                // A download needs no clipboard permission and no secure origin,
                // so it works precisely where the copy just failed.
                const blob = new Blob([uncopiedToken], { type: "text/plain" });
                const href = URL.createObjectURL(blob);
                const a = document.createElement("a");
                a.href = href;
                a.download = "exsiem-log-source-token.txt";
                document.body.appendChild(a);
                a.click();
                document.body.removeChild(a);
                URL.revokeObjectURL(href);
              }}
            >
              Download
            </Button>
            <Button
              variant="destructive"
              onClick={() => { setUncopiedToken(null); setRetryCopyFailed(false); }}
            >
              I have saved it
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <SourceActivationGuide open={guideOpen} onOpenChange={setGuideOpen} />

      <Dialog open={isCreateOpen || !!selectedSource} onOpenChange={(open) => {
        if (!open) {
          setIsCreateOpen(false);
          setSelectedSource(null);
          resetForm();
        }
      }}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle>{selectedSource ? 'Edit Log Source' : 'Add Log Source'}</DialogTitle>
          </DialogHeader>
          <div className="space-y-4">
            <div>
              <Label htmlFor="name">Source Name</Label>
              <Input
                id="name"
                value={formData.name}
                onChange={(e) => setFormData({ ...formData, name: e.target.value })}
                placeholder="e.g., Main Firewall"
                data-testid="input-source-name"
              />
            </div>
            <div>
              <Label htmlFor="description">Description</Label>
              <Textarea
                id="description"
                value={formData.description}
                onChange={(e) => setFormData({ ...formData, description: e.target.value })}
                placeholder="Describe this log source..."
                data-testid="input-source-description"
              />
            </div>
            <div className="grid grid-cols-2 gap-4">
              <div>
                <Label htmlFor="sourceType">Ingestion Type</Label>
                <Select value={formData.sourceType} onValueChange={(v) => setFormData({ ...formData, sourceType: v })}>
                  <SelectTrigger data-testid="select-source-type">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {Object.entries(SOURCE_TYPE_LABELS).map(([val, label]) => (
                      <SelectItem key={val} value={val}>{label}</SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div>
                <Label htmlFor="parserType">Parser Format</Label>
                <Select value={formData.parserType} onValueChange={(v) => setFormData({ ...formData, parserType: v })}>
                  <SelectTrigger data-testid="select-parser-type">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {Object.entries(PARSER_TYPE_LABELS).map(([val, label]) => (
                      <SelectItem key={val} value={val}>{label}</SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
            </div>
            {['syslog_udp', 'syslog_tcp', 'syslog_tls'].includes(formData.sourceType) && (
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <Label htmlFor="listenPort">Syslog Listener Port</Label>
                  <NumberInput
                    id="listenPort"
                    value={formData.listenPort || 5514}
                    onValueChange={(v) => setFormData({
                      ...formData,
                      listenPort: v,
                    })}
                    fallback={5514}
                    data-testid="input-port"
                  />
                  <p className="text-xs text-muted-foreground mt-1">
                    Multiple sources can share the same port — one shared listener receives all.
                  </p>
                </div>
                <div>
                  <Label htmlFor="sourceIp">Device IP / CIDR <span className="text-muted-foreground font-normal">(optional)</span></Label>
                  <Input
                    id="sourceIp"
                    placeholder="10.0.1.15 or 10.0.0.0/24"
                    value={(formData as any).sourceIp || ""}
                    onChange={(e) => setFormData({ ...formData, sourceIp: e.target.value } as any)}
                  />
                  {(formData as any).sourceIp && !isIpOrCidr((formData as any).sourceIp) ? (
                    <p className="text-xs text-red-500 mt-1" data-testid="error-source-ip">
                      Device IP {IP_OR_CIDR_MESSAGE}
                    </p>
                  ) : (
                    <p className="text-xs text-muted-foreground mt-1">
                      Device address for display and future source routing.
                    </p>
                  )}
                </div>
              </div>
            )}
            {formData.sourceType === 'cloud_api' && (
              <div className="space-y-3">
                <div>
                  <Label>Vendor Quick-Start</Label>
                  <div className="flex flex-wrap gap-1.5 mt-1">
                    {CLOUD_API_TEMPLATES.map((tpl) => (
                      <Button
                        key={tpl.name}
                        type="button"
                        size="sm"
                        variant="outline"
                        className="h-7 text-xs"
                        onClick={() => setFormData((prev: any) => ({
                          ...prev,
                          name: prev.name || tpl.name,
                          apiEndpoint: tpl.endpoint,
                          pollCredentials: {
                            authType: tpl.authType,
                            eventsPath: tpl.eventsPath,
                            timestampField: tpl.timestampField,
                            messageField: tpl.messageField,
                            cursorField: tpl.cursorField,
                            cursorParam: tpl.cursorParam,
                          },
                        }))}
                      >
                        {tpl.label}
                      </Button>
                    ))}
                  </div>
                  <p className="text-xs text-muted-foreground mt-1">Select a template to pre-fill endpoint and parsing settings.</p>
                </div>
                <div>
                  <Label htmlFor="apiEndpoint">API Endpoint URL</Label>
                  <div className="flex gap-2">
                    <Input
                      id="apiEndpoint"
                      type="url"
                      placeholder="https://api.example.com/v1/logs"
                      value={formData.apiEndpoint || ""}
                      onChange={(e) => {
                        setFormData({ ...formData, apiEndpoint: e.target.value });
                        setEndpointValidation(null);
                      }}
                      data-testid="input-api-endpoint"
                    />
                    {formData.apiEndpoint && (
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        className="whitespace-nowrap"
                        disabled={validateEndpointMutation.isPending}
                        onClick={() => {
                          setEndpointValidation(null);
                          validateEndpointMutation.mutate({
                            apiEndpoint: formData.apiEndpoint,
                            pollCredentials: (formData as any).pollCredentials,
                            eventsPath: (formData as any).pollCredentials?.eventsPath,
                            timestampField: (formData as any).pollCredentials?.timestampField,
                            messageField: (formData as any).pollCredentials?.messageField,
                          });
                        }}
                      >
                        {validateEndpointMutation.isPending ? (
                          <><Loader2 className="h-3 w-3 mr-1 animate-spin" />Testing…</>
                        ) : (
                          <><Wifi className="h-3 w-3 mr-1" />Validate</>
                        )}
                      </Button>
                    )}
                  </div>
                  {endpointValidation && (
                    <div className={`mt-2 p-2 rounded text-xs border ${endpointValidation.ok ? 'bg-green-950/30 border-green-800 text-green-300' : 'bg-red-950/30 border-red-800 text-red-300'}`}>
                      {endpointValidation.ok ? (
                        <>
                          <span className="font-semibold text-green-400">✓ Connection successful</span>
                          {endpointValidation.eventCount > 0
                            ? ` — ${endpointValidation.eventCount} event(s) found`
                            : ' — endpoint reachable (no events returned)'}
                          {endpointValidation.sample.length > 0 && (
                            <div className="mt-1 space-y-1">
                              {endpointValidation.sample.map((e, i) => (
                                <div key={i} className="text-muted-foreground truncate">• {e.message}</div>
                              ))}
                            </div>
                          )}
                        </>
                      ) : (
                        <><span className="font-semibold text-red-400">✗ Connection failed</span>{endpointValidation.error ? `: ${endpointValidation.error}` : ''}</>
                      )}
                    </div>
                  )}
                  <p className="text-xs text-muted-foreground mt-1">
                    For pull-based ingestion. Leave blank to use the push ingest URL instead.
                  </p>
                </div>
                {formData.apiEndpoint && (
                  <>
                    <div>
                      <Label htmlFor="pollInterval">Poll Interval (minutes)</Label>
                      <NumberInput
                        id="pollInterval"
                        min={1}
                        max={1440}
                        placeholder="5"
                        value={(formData as any).pollIntervalMinutes || 5}
                        onValueChange={(v) => setFormData({ ...formData, pollIntervalMinutes: v })}
                        fallback={5}
                      />
                    </div>
                    <div>
                      <Label htmlFor="authType">Authentication</Label>
                      <Select
                        value={(formData as any).pollCredentials?.authType || "none"}
                        onValueChange={(v) => setFormData({
                          ...formData,
                          pollCredentials: { ...((formData as any).pollCredentials || {}), authType: v }
                        } as any)}
                      >
                        <SelectTrigger id="authType">
                          <SelectValue placeholder="No auth" />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="none">No authentication</SelectItem>
                          <SelectItem value="bearer">Bearer token</SelectItem>
                          <SelectItem value="api_key">API key header</SelectItem>
                          <SelectItem value="basic">Basic auth (username/password)</SelectItem>
                        </SelectContent>
                      </Select>
                    </div>
                    {(formData as any).pollCredentials?.authType === "bearer" && (
                      <div>
                        <Label>Bearer Token</Label>
                        <Input
                          type="password"
                          placeholder="eyJhbGci..."
                          value={(formData as any).pollCredentials?.token || ""}
                          onChange={(e) => setFormData({
                            ...formData,
                            pollCredentials: { ...((formData as any).pollCredentials || {}), token: e.target.value }
                          } as any)}
                        />
                      </div>
                    )}
                    {(formData as any).pollCredentials?.authType === "api_key" && (
                      <div className="grid grid-cols-2 gap-2">
                        <div>
                          <Label>Header Name</Label>
                          <Input
                            placeholder="X-API-Key"
                            value={(formData as any).pollCredentials?.apiKeyHeader || ""}
                            onChange={(e) => setFormData({
                              ...formData,
                              pollCredentials: { ...((formData as any).pollCredentials || {}), apiKeyHeader: e.target.value }
                            } as any)}
                          />
                        </div>
                        <div>
                          <Label>API Key Value</Label>
                          <Input
                            type="password"
                            placeholder="your-api-key"
                            value={(formData as any).pollCredentials?.apiKeyValue || ""}
                            onChange={(e) => setFormData({
                              ...formData,
                              pollCredentials: { ...((formData as any).pollCredentials || {}), apiKeyValue: e.target.value }
                            } as any)}
                          />
                        </div>
                      </div>
                    )}
                    {(formData as any).pollCredentials?.authType === "basic" && (
                      <div className="grid grid-cols-2 gap-2">
                        <div>
                          <Label>Username</Label>
                          <Input
                            placeholder="admin"
                            value={(formData as any).pollCredentials?.username || ""}
                            onChange={(e) => setFormData({
                              ...formData,
                              pollCredentials: { ...((formData as any).pollCredentials || {}), username: e.target.value }
                            } as any)}
                          />
                        </div>
                        <div>
                          <Label>Password</Label>
                          <Input
                            type="password"
                            placeholder="••••••••"
                            value={(formData as any).pollCredentials?.password || ""}
                            onChange={(e) => setFormData({
                              ...formData,
                              pollCredentials: { ...((formData as any).pollCredentials || {}), password: e.target.value }
                            } as any)}
                          />
                        </div>
                      </div>
                    )}
                    <div className="space-y-2 pt-1">
                      <Label className="text-xs font-semibold text-muted-foreground uppercase tracking-wide">Advanced Response Parsing</Label>
                      <div className="grid grid-cols-2 gap-2">
                        <div>
                          <Label className="text-xs">Events Array Path</Label>
                          <Input
                            className="h-7 text-xs"
                            placeholder="data.events (dot-notation)"
                            value={(formData as any).pollCredentials?.eventsPath || ""}
                            onChange={(e) => setFormData({
                              ...formData,
                              pollCredentials: { ...((formData as any).pollCredentials || {}), eventsPath: e.target.value }
                            } as any)}
                          />
                        </div>
                        <div>
                          <Label className="text-xs">Timestamp Field</Label>
                          <Input
                            className="h-7 text-xs"
                            placeholder="timestamp"
                            value={(formData as any).pollCredentials?.timestampField || ""}
                            onChange={(e) => setFormData({
                              ...formData,
                              pollCredentials: { ...((formData as any).pollCredentials || {}), timestampField: e.target.value }
                            } as any)}
                          />
                        </div>
                        <div>
                          <Label className="text-xs">Message Field</Label>
                          <Input
                            className="h-7 text-xs"
                            placeholder="message"
                            value={(formData as any).pollCredentials?.messageField || ""}
                            onChange={(e) => setFormData({
                              ...formData,
                              pollCredentials: { ...((formData as any).pollCredentials || {}), messageField: e.target.value }
                            } as any)}
                          />
                        </div>
                        <div>
                          <Label className="text-xs">Cursor Field</Label>
                          <Input
                            className="h-7 text-xs"
                            placeholder="id"
                            value={(formData as any).pollCredentials?.cursorField || ""}
                            onChange={(e) => setFormData({
                              ...formData,
                              pollCredentials: { ...((formData as any).pollCredentials || {}), cursorField: e.target.value }
                            } as any)}
                          />
                        </div>
                      </div>
                    </div>
                  </>
                )}
              </div>
            )}
            {isSuperAdmin && tenants.length > 0 && (
              <div>
                <Label htmlFor="tenantId">Tenant (data isolation)</Label>
                <TenantPicker
                  mode="single"
                  options={(tenants as any[]).map((t: any) => ({ id: t.id, name: t.name }))}
                  selected={new Set(formData.tenantId ? [formData.tenantId] : [])}
                  onChange={(next) => { const [v] = [...next]; setFormData({ ...formData, tenantId: v ?? "" }); }}
                  placeholder="Current tenant"
                  label="Tenant this source's logs are stored under"
                  className="w-full"
                  testId="select-tenant"
                />
                <p className="text-xs text-muted-foreground mt-1">Logs from this source are stored under the selected tenant.</p>
              </div>
            )}
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => {
              setIsCreateOpen(false);
              setSelectedSource(null);
              resetForm();
            }}>
              Cancel
            </Button>
            <Button
              onClick={() => {
                if (selectedSource) {
                  updateMutation.mutate({ id: selectedSource.id, data: formData });
                } else {
                  createMutation.mutate(formData);
                }
              }}
              disabled={createMutation.isPending || updateMutation.isPending || !formData.name}
              data-testid="btn-save-source"
            >
              {(createMutation.isPending || updateMutation.isPending) && (
                <Loader2 className="h-4 w-4 mr-2 animate-spin" />
              )}
              {selectedSource ? 'Update Source' : 'Add Source'}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Bulk Upload Dialog */}
      <Dialog open={isBulkUploadOpen} onOpenChange={(open) => {
        if (!open) {
          setIsBulkUploadOpen(false);
          setParsedSources([]);
          setUploadError(null);
        }
      }}>
        <DialogContent className="max-w-3xl max-h-[90vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <Upload className="h-5 w-5" />
              Bulk Import Log Sources
            </DialogTitle>
            <DialogDescription>
              Upload a CSV file to add multiple log sources at once
            </DialogDescription>
          </DialogHeader>

          <Tabs defaultValue="upload" className="w-full">
            <TabsList className="grid w-full grid-cols-2">
              <TabsTrigger value="upload">Upload CSV</TabsTrigger>
              <TabsTrigger value="instructions">Format &amp; Examples</TabsTrigger>
            </TabsList>

            <TabsContent value="instructions" className="space-y-4">
              <Alert>
                <Info className="h-4 w-4" />
                <AlertTitle>CSV Column Reference</AlertTitle>
                <AlertDescription className="mt-2">
                  <div className="text-sm space-y-2">
                    <p className="text-xs text-muted-foreground">Columns can be in any order — the header row is used to identify them. Columns 6–8 are optional and are recorded in the source description for full-text search.</p>
                    <div className="bg-muted p-3 rounded-lg space-y-1.5 text-xs font-mono">
                      <div><span className="font-bold text-blue-500">name</span> <span className="text-muted-foreground">(required)</span> — unique display name</div>
                      <div><span className="text-foreground/80">description</span> <span className="text-muted-foreground">(optional)</span> — free-text description</div>
                      <div><span className="font-bold text-blue-500">sourceType</span> <span className="text-muted-foreground">(required)</span> — {VALID_SOURCE_TYPES.join(' | ')}</div>
                      <div><span className="text-foreground/80">parserType</span> <span className="text-muted-foreground">(optional)</span> — {VALID_PARSER_TYPES.join(' | ')}</div>
                      <div><span className="text-foreground/80">listenPort</span> <span className="text-muted-foreground">(optional)</span> — TCP/UDP port (default 5514)</div>
                      <div><span className="text-foreground/80">hostname</span> <span className="text-muted-foreground">(optional)</span> — device hostname or IP</div>
                      <div><span className="text-foreground/80">cveIds</span> <span className="text-muted-foreground">(optional)</span> — CVE IDs being monitored, <em>quote if multiple</em></div>
                      <div><span className="text-foreground/80">assetGroup</span> <span className="text-muted-foreground">(optional)</span> — e.g. Production, DMZ, Network</div>
                    </div>
                  </div>
                </AlertDescription>
              </Alert>

              <div className="space-y-2">
                <p className="text-sm font-semibold">Standard template</p>
                <pre className="bg-muted p-3 rounded-lg text-xs overflow-x-auto whitespace-pre">{CSV_TEMPLATE}</pre>
                <Button onClick={() => downloadTemplate(CSV_TEMPLATE, 'log_sources_template.csv')} variant="outline" size="sm" className="w-full">
                  <Download className="h-4 w-4 mr-2" />Download Standard Template
                </Button>
              </div>

              <div className="space-y-2">
                <p className="text-sm font-semibold flex items-center gap-1.5">
                  <Shield className="h-4 w-4 text-orange-400" />CVE-focused template
                </p>
                <p className="text-xs text-muted-foreground">Use this format when importing from a vulnerability scanner export (Nessus, Qualys, Tenable). One row per affected device. CVE IDs are recorded in the source description for correlation queries.</p>
                <pre className="bg-muted p-3 rounded-lg text-xs overflow-x-auto whitespace-pre">{CVE_CSV_TEMPLATE}</pre>
                <Button onClick={() => downloadTemplate(CVE_CSV_TEMPLATE, 'log_sources_cve_template.csv')} variant="outline" size="sm" className="w-full">
                  <Download className="h-4 w-4 mr-2" />Download CVE Template
                </Button>
              </div>
            </TabsContent>

            <TabsContent value="upload" className="space-y-4">
              {parsedSources.length === 0 ? (
                <>
                  <div
                    {...getCsvRootProps()}
                    className={`border-2 border-dashed rounded-lg p-8 transition-colors cursor-pointer text-center ${
                      isCsvDragActive
                        ? 'border-blue-500 bg-blue-50 dark:bg-blue-900/20'
                        : 'border-border hover:border-blue-400'
                    }`}
                  >
                    <input {...getCsvInputProps()} data-testid="input-csv-upload" />
                    {isUploading ? (
                      <Loader2 className="h-10 w-10 mx-auto animate-spin text-blue-500" />
                    ) : (
                      <>
                        <FileText className="h-10 w-10 mx-auto text-muted-foreground mb-3" />
                        <p className="text-lg font-medium text-foreground/80">
                          {isCsvDragActive ? 'Drop your CSV file here' : 'Drag & drop your CSV file here'}
                        </p>
                        <p className="text-sm text-muted-foreground mt-1">or click to browse</p>
                        <p className="text-xs text-muted-foreground mt-3">Only .csv files are accepted</p>
                      </>
                    )}
                  </div>

                  {uploadError && (
                    <Alert variant="destructive">
                      <AlertCircle className="h-4 w-4" />
                      <AlertTitle>Upload Error</AlertTitle>
                      <AlertDescription>{uploadError}</AlertDescription>
                    </Alert>
                  )}

                  <Alert>
                    <HelpCircle className="h-4 w-4" />
                    <AlertTitle>Need help?</AlertTitle>
                    <AlertDescription>
                      Switch to the "Format Instructions" tab to see exactly how to format your CSV file, 
                      or download our sample template to get started quickly.
                    </AlertDescription>
                  </Alert>
                </>
              ) : (
                <>
                  <div className="flex items-center justify-between">
                    <div>
                      <p className="font-medium">{parsedSources.length} log source(s) found</p>
                      <p className="text-sm text-muted-foreground">
                        {parsedSources.filter(s => s.isValid).length} valid, {parsedSources.filter(s => !s.isValid).length} with errors
                      </p>
                    </div>
                    <Button variant="outline" size="sm" onClick={() => setParsedSources([])}>
                      Upload Different File
                    </Button>
                  </div>

                  <div className="max-h-64 overflow-y-auto border rounded-lg">
                    <table className="w-full text-sm">
                      <thead className="bg-muted sticky top-0">
                        <tr>
                          <th className="px-3 py-2 text-left">Status</th>
                          <th className="px-3 py-2 text-left">Name</th>
                          <th className="px-3 py-2 text-left">Type</th>
                          <th className="px-3 py-2 text-left">Protocol</th>
                          <th className="px-3 py-2 text-left">IP / Host</th>
                          <th className="px-3 py-2 text-left">CVE IDs</th>
                          <th className="px-3 py-2 text-left">Issues</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y">
                        {parsedSources.map((source, idx) => (
                          <tr key={`${source.name ?? idx}-${idx}`} className={source.isValid ? '' : 'bg-red-50 dark:bg-red-900/20'}>
                            <td className="px-3 py-2">
                              {source.isValid ? (
                                <CheckCircle className="h-4 w-4 text-green-500" />
                              ) : (
                                <XCircle className="h-4 w-4 text-red-500" />
                              )}
                            </td>
                            <td className="px-3 py-2 font-medium">{source.name}</td>
                            <td className="px-3 py-2">{SOURCE_TYPE_LABELS[source.sourceType] ?? source.sourceType}</td>
                            <td className="px-3 py-2">{source.parserType}</td>
                            <td className="px-3 py-2 text-xs font-mono text-muted-foreground">{source.sourceIp || source.hostname || '—'}</td>
                            <td className="px-3 py-2 text-xs max-w-[140px]">
                              {source.cveIds
                                ? source.cveIds.split(',').map(c => c.trim()).filter(Boolean).map(cve => (
                                    <span key={cve} className="inline-block bg-orange-100 dark:bg-orange-900/40 text-orange-700 dark:text-orange-300 rounded px-1 mr-0.5 mb-0.5 text-[10px] font-mono">{cve}</span>
                                  ))
                                : <span className="text-muted-foreground">—</span>}
                            </td>
                            <td className="px-3 py-2 text-xs text-red-600">
                              {source.errors.join(', ')}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>

                  {parsedSources.some(s => !s.isValid) && (
                    <Alert variant="destructive">
                      <AlertCircle className="h-4 w-4" />
                      <AlertTitle>Some rows have errors</AlertTitle>
                      <AlertDescription>
                        Rows with errors will be skipped during import. Fix your CSV file and re-upload to include them.
                      </AlertDescription>
                    </Alert>
                  )}
                </>
              )}
            </TabsContent>
          </Tabs>

          <DialogFooter>
            <Button variant="outline" onClick={() => {
              setIsBulkUploadOpen(false);
              setParsedSources([]);
              setUploadError(null);
            }}>
              Cancel
            </Button>
            {parsedSources.length > 0 && (
              <Button 
                onClick={handleBulkImport}
                disabled={bulkCreateMutation.isPending || parsedSources.filter(s => s.isValid).length === 0}
                data-testid="btn-confirm-import"
              >
                {bulkCreateMutation.isPending && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}
                Import {parsedSources.filter(s => s.isValid).length} Source(s)
              </Button>
            )}
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Platform API Source Setup Dialog */}
      <Dialog open={platformDialogOpen} onOpenChange={(open) => {
        if (!open) { setPlatformDialogOpen(false); setPlatformTestResult(null); }
      }}>
        <DialogContent className="max-w-lg max-h-[90vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <Plug className={`h-5 w-5 ${PLATFORM_API_META[platformFormPlatform]?.color}`} />
              {platformEditingId ? "Edit Integration" : `Connect ${PLATFORM_API_META[platformFormPlatform]?.label}`}
            </DialogTitle>
            <DialogDescription>
              {PLATFORM_API_META[platformFormPlatform]?.authNote} — ExSIEM polls the platform API on your configured schedule.
            </DialogDescription>
          </DialogHeader>

          <div className="space-y-4">
            {/* Integration name */}
            <div>
              <Label htmlFor="plt-name">Integration Name</Label>
              <Input
                id="plt-name"
                value={platformForm._name || ""}
                onChange={(e) => setPlatformForm(f => ({ ...f, _name: e.target.value }))}
                placeholder={PLATFORM_API_META[platformFormPlatform]?.label}
              />
            </div>

            {/* Setup guide */}
            <div className="rounded-lg border border-blue-500/30 bg-blue-950/20 p-3">
              <p className="text-xs font-semibold text-blue-400 mb-1 flex items-center gap-1">
                <Info className="h-3.5 w-3.5" />Where to find these credentials
              </p>
              <p className="text-xs text-blue-200/80 whitespace-pre-wrap leading-relaxed">
                {PLATFORM_API_META[platformFormPlatform]?.setupGuide}
              </p>
            </div>

            {/* Credential fields */}
            {PLATFORM_API_META[platformFormPlatform]?.fields.map((f) => (
              <div key={f.key}>
                <Label htmlFor={`plt-${f.key}`}>{f.label}</Label>
                <Input
                  id={`plt-${f.key}`}
                  type={f.type || "text"}
                  placeholder={f.placeholder || ""}
                  value={platformForm[f.key] || ""}
                  onChange={(e) => setPlatformForm(pf => ({ ...pf, [f.key]: e.target.value }))}
                />
                {f.help && <p className="text-xs text-muted-foreground mt-1">{f.help}</p>}
              </div>
            ))}

            {/* Poll interval */}
            <div>
              <Label htmlFor="plt-interval">Poll Interval (seconds)</Label>
              <Input
                id="plt-interval"
                type="number"
                min={30}
                max={86400}
                value={platformForm._pollInterval || "120"}
                onChange={(e) => setPlatformForm(f => ({ ...f, _pollInterval: e.target.value }))}
              />
              <p className="text-xs text-muted-foreground mt-1">Minimum 30s. Default 120s (2 minutes).</p>
            </div>

            {/* Test result */}
            {platformTestResult && (
              <div className={`rounded p-2 text-xs border flex items-start gap-2 ${platformTestResult.ok ? 'bg-green-950/30 border-green-700 text-green-300' : 'bg-red-950/30 border-red-700 text-red-300'}`}>
                {platformTestResult.ok
                  ? <CheckCircle2 className="h-4 w-4 shrink-0 text-green-400 mt-0.5" />
                  : <XCircle className="h-4 w-4 shrink-0 text-red-400 mt-0.5" />}
                <span>{platformTestResult.msg}</span>
              </div>
            )}
          </div>

          <DialogFooter className="gap-2 mt-2">
            <Button variant="outline" onClick={() => { setPlatformDialogOpen(false); setPlatformTestResult(null); }}>
              Cancel
            </Button>
            <Button
              variant="outline"
              onClick={() => {
                // Edit mode reuses the saved (encrypted) secrets on the server.
                // Create mode sends the in-progress form payload to the
                // transient-test endpoint so credentials get validated
                // before any row is written.
                if (platformEditingId) {
                  testCollectorMut.mutate(platformEditingId);
                } else {
                  testCollectorDraftMut.mutate(buildPlatformPayload());
                }
              }}
              disabled={
                testCollectorMut.isPending || testCollectorDraftMut.isPending
                || !platformForm._name
              }
            >
              {(testCollectorMut.isPending || testCollectorDraftMut.isPending)
                ? <Loader2 className="h-4 w-4 mr-2 animate-spin" />
                : <Wifi className="h-4 w-4 mr-2" />}
              Test Connection
            </Button>
            <Button
              onClick={submitPlatformForm}
              disabled={
                createCollectorMut.isPending || updateCollectorMut.isPending ||
                !platformForm._name
              }
            >
              {(createCollectorMut.isPending || updateCollectorMut.isPending) && (
                <Loader2 className="h-4 w-4 mr-2 animate-spin" />
              )}
              {platformEditingId ? "Update Integration" : "Add Integration"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Token reveal dialog — shown once after a push-type source is created */}
      <Dialog open={!!newSourceToken} onOpenChange={() => setNewSourceToken(null)}>
        <DialogContent className="max-w-2xl max-h-[85vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle>Log Source Created — Integration Setup</DialogTitle>
            <DialogDescription>
              Your API token is shown once. Copy it now and store it securely.
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-4">
            <div className="grid grid-cols-2 gap-3">
              <div>
                <Label className="text-xs text-muted-foreground">Source name</Label>
                <p className="font-medium text-sm">{newSourceToken?.name}</p>
              </div>
              <div>
                <Label className="text-xs text-muted-foreground">Type</Label>
                <p className="font-medium text-sm">{SOURCE_TYPE_LABELS[newSourceToken?.sourceType ?? ""] ?? newSourceToken?.sourceType}</p>
              </div>
            </div>

            <ExternalAddressNotice address={externalAddress} />

            <div>
              <Label className="text-xs text-muted-foreground">Ingest endpoint</Label>
              <div className="flex items-center gap-2 mt-1">
                <code className="flex-1 text-xs bg-muted p-2 rounded break-all">
                  POST {externalOrigin}/api/siem/log-sources/{newSourceToken?.id}/ingest
                </code>
                <Button size="icon" variant="outline" className="shrink-0"
                  aria-label="Copy ingest endpoint URL"
                  onClick={async () => { if (await copyText(`${externalOrigin}/api/siem/log-sources/${newSourceToken?.id}/ingest`)) { toast({ title: "Copied", description: "Endpoint URL copied." }); } else { toast({ title: "Copy failed", description: "Could not copy the endpoint URL.", variant: "destructive" }); } }}>
                  <Copy className="h-4 w-4" />
                </Button>
              </div>
            </div>

            <div>
              <Label className="text-xs text-muted-foreground">API token (copy now — not shown again)</Label>
              <div className="flex items-center gap-2 mt-1">
                <code className="flex-1 text-xs bg-muted p-2 rounded break-all select-all font-mono">
                  {newSourceToken?.token}
                </code>
                <Button size="icon" variant="outline" className="shrink-0"
                  aria-label="Copy API token"
                  onClick={async () => { if (newSourceToken?.token) { if (await copyText(newSourceToken.token)) { toast({ title: "Copied", description: "API token copied to clipboard." }); } else { toast({ title: "Copy failed", description: "Could not copy the API token.", variant: "destructive" }); } } }}>
                  <Copy className="h-4 w-4" />
                </Button>
              </div>
            </div>

            <div className="border rounded-lg p-3 bg-muted/40 space-y-2">
              <p className="text-xs font-semibold text-muted-foreground uppercase tracking-wide">Quick Start Example</p>
              {newSourceToken?.sourceType === "beats" ? (
                <div className="space-y-1">
                  <p className="text-xs text-muted-foreground">Add to your Filebeat/Metricbeat output config:</p>
                  <pre className="text-xs bg-background p-2 rounded overflow-x-auto">{`output.http:
  enabled: true
  hosts: ["${externalOrigin}"]
  path: "/api/siem/log-sources/${newSourceToken?.id}/ingest"
  headers:
    x-api-key: "${newSourceToken?.token}"`}</pre>
                </div>
              ) : newSourceToken?.sourceType === "kafka" ? (
                <div className="space-y-1">
                  <p className="text-xs text-muted-foreground">Configure Kafka Connect HTTP Sink:</p>
                  <pre className="text-xs bg-background p-2 rounded overflow-x-auto">{`connector.class=io.confluent.connect.http.HttpSinkConnector
http.api.url=${externalOrigin}/api/siem/log-sources/${newSourceToken?.id}/ingest
request.method=POST
headers=x-api-key:${newSourceToken?.token},Content-Type:application/json`}</pre>
                </div>
              ) : newSourceToken?.sourceType === "cloud_api" ? (
                <div className="space-y-1">
                  <p className="text-xs text-muted-foreground">Configure your cloud service to forward events to ExSIEM. Example using curl:</p>
                  <pre className="text-xs bg-background p-2 rounded overflow-x-auto">{`curl -X POST \\
  ${externalOrigin}/api/siem/log-sources/${newSourceToken?.id}/ingest \\
  -H "x-api-key: ${newSourceToken?.token}" \\
  -H "Content-Type: application/json" \\
  -d '[{"timestamp":"2024-01-01T00:00:00Z","level":"info","message":"...","source":"cloud"}]'`}</pre>
                  <p className="text-xs text-muted-foreground mt-2">For AWS: use EventBridge → Lambda → HTTP POST<br/>For Azure: use Event Hub → Azure Function → HTTP POST<br/>For GCP: use Pub/Sub → Cloud Function → HTTP POST</p>
                </div>
              ) : (
                <div className="space-y-1">
                  <p className="text-xs text-muted-foreground">Send JSON logs via HTTP POST:</p>
                  <pre className="text-xs bg-background p-2 rounded overflow-x-auto">{`curl -X POST \\
  ${externalOrigin}/api/siem/log-sources/${newSourceToken?.id}/ingest \\
  -H "x-api-key: ${newSourceToken?.token}" \\
  -H "Content-Type: application/json" \\
  -d '[{"timestamp":"2024-01-01T00:00:00Z","level":"warn","message":"Login failed","source":"app"}]'`}</pre>
                </div>
              )}
            </div>
          </div>
          <DialogFooter className="gap-2">
            <Button variant="outline" onClick={async () => { if (await copyText(newSourceToken?.token ?? "")) { toast({ title: "Copied" }); } else { toast({ title: "Copy failed", variant: "destructive" }); } }}>
              <Copy className="h-4 w-4 mr-2" /> Copy Token
            </Button>
            <Button onClick={() => setNewSourceToken(null)}>Done</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      </PageContainer>
    </div>
    </RoleGuard>
  );
}

// ── Custom Parsers Section (QRadar DSM Editor equivalent) ────────────────────

// ── Parse Health ──────────────────────────────────────────────────────────────
// Per-source parser distribution + fallback rate + drift flags, from
// GET /api/system/parser-health (admin-gated). Answers "is my firewall still
// being parsed as a firewall" — a source whose events keep flowing while its
// fallback share climbs has silently lost field extraction/detection coverage.
interface ParseHealthSourceRow {
  tenantId: string;
  source: string;
  total: number;
  fallbackPct: number;
  dominantParser: string;
  dominantSharePct: number;
  extractionDepthPct?: number;
  distribution: Record<string, number>;
  windowStart: string;
  drift?: "fallback-spike" | "dominant-change" | "field-loss";
}
interface ParseHealthResponse {
  parserHealth: {
    sources: number; recorded: number; fallback: number; fallbackRatePct: number;
    windowRolls: number; evictions: number; top: ParseHealthSourceRow[];
  };
  sourceRates: { totalSources: number; topSources: Array<{ source: string; currentEps: number; peakEps: number; totalEvents: number; verdict: string }> };
}

function ParseHealthSection() {
  const { data, isLoading, isError } = useQuery<ParseHealthResponse>({
    queryKey: ["/api/system/parser-health"],
    refetchInterval: 30_000,
  });

  if (isLoading) {
    return <Card><CardContent className="pt-6 text-sm text-muted-foreground">Loading parse health…</CardContent></Card>;
  }
  if (isError || !data) {
    return (
      <Card>
        <CardContent className="pt-6 text-sm text-muted-foreground">
          Parse health requires an admin session. If you are an admin and still see this, the server may not have received any parsed events yet.
        </CardContent>
      </Card>
    );
  }
  const ph = data.parserHealth;
  const fallbackBadge = (pct: number) =>
    pct >= 30 ? "destructive" : pct >= 10 ? "secondary" : "outline";

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        <Card><CardContent className="pt-6">
          <div className="text-2xl font-bold" data-testid="ph-sources">{ph.sources}</div>
          <p className="text-xs text-muted-foreground">Active sources (current window)</p>
        </CardContent></Card>
        <Card><CardContent className="pt-6">
          <div className="text-2xl font-bold">{formatNumber(ph.recorded)}</div>
          <p className="text-xs text-muted-foreground">Lines attributed</p>
        </CardContent></Card>
        <Card><CardContent className="pt-6">
          <div className="text-2xl font-bold">{ph.fallbackRatePct}%</div>
          <p className="text-xs text-muted-foreground">Overall fallback rate (raw / kv-generic)</p>
        </CardContent></Card>
        <Card><CardContent className="pt-6">
          <div className="text-2xl font-bold">{ph.top.filter(s => s.drift).length}</div>
          <p className="text-xs text-muted-foreground">Sources with parse drift</p>
        </CardContent></Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Per-Source Parse Health</CardTitle>
          <CardDescription>
            Worst parse health first. A high fallback share means events are stored but not understood —
            field extraction and detection coverage are degraded for that source. Drift badges mean the
            source's parsing CHANGED between windows (device format/firmware change).
          </CardDescription>
        </CardHeader>
        <CardContent>
          {ph.top.length === 0 ? (
            <p className="text-sm text-muted-foreground">No parsed traffic in the current window yet.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b text-left text-muted-foreground">
                    <th className="py-2 pr-4">Source</th>
                    <th className="py-2 pr-4">Dominant parser</th>
                    <th className="py-2 pr-4">Share</th>
                    <th className="py-2 pr-4">Fallback</th>
                    <th className="py-2 pr-4">Depth</th>
                    <th className="py-2 pr-4">Events</th>
                    <th className="py-2 pr-4">Status</th>
                  </tr>
                </thead>
                <tbody>
                  {ph.top.map((s) => (
                    <tr key={`${s.tenantId}-${s.source}`} className="border-b last:border-0" data-testid={`ph-row-${s.source}`}>
                      <td className="py-2 pr-4 font-medium">{s.source}</td>
                      <td className="py-2 pr-4 font-mono text-xs">{s.dominantParser || "—"}</td>
                      <td className="py-2 pr-4">{s.dominantSharePct}%</td>
                      <td className="py-2 pr-4">
                        <Badge variant={fallbackBadge(s.fallbackPct)}>{s.fallbackPct}%</Badge>
                      </td>
                      <td className="py-2 pr-4">{s.extractionDepthPct !== undefined ? `${s.extractionDepthPct}%` : "—"}</td>
                      <td className="py-2 pr-4">{formatNumber(s.total)}</td>
                      <td className="py-2 pr-4">
                        {s.drift === "fallback-spike" && <Badge variant="destructive">Parse degraded</Badge>}
                        {s.drift === "dominant-change" && <Badge variant="destructive">Parser changed</Badge>}
                        {s.drift === "field-loss" && <Badge variant="destructive">Fields stopped extracting</Badge>}
                        {!s.drift && s.fallbackPct < 10 && <Badge variant="outline">Healthy</Badge>}
                        {!s.drift && s.fallbackPct >= 10 && <Badge variant="secondary">Partial</Badge>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>

      {data.sourceRates?.topSources?.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle>Top Sources by Volume</CardTitle>
            <CardDescription>Current events-per-second ranking with rate-limiter verdicts.</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b text-left text-muted-foreground">
                    <th className="py-2 pr-4">Source</th>
                    <th className="py-2 pr-4">Current EPS</th>
                    <th className="py-2 pr-4">Peak EPS</th>
                    <th className="py-2 pr-4">Total events</th>
                    <th className="py-2 pr-4">Verdict</th>
                  </tr>
                </thead>
                <tbody>
                  {data.sourceRates.topSources.map((s, i) => (
                    <tr key={i} className="border-b last:border-0">
                      <td className="py-2 pr-4 font-medium">{s.source}</td>
                      <td className="py-2 pr-4">{s.currentEps}</td>
                      <td className="py-2 pr-4">{s.peakEps}</td>
                      <td className="py-2 pr-4">{formatNumber(s.totalEvents)}</td>
                      <td className="py-2 pr-4">
                        <Badge variant={s.verdict === "allow" ? "outline" : s.verdict === "block" ? "destructive" : "secondary"}>{s.verdict}</Badge>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </CardContent>
        </Card>
      )}
    </div>
  );
}

function CustomParsersSection() {
  const [showCreate, setShowCreate] = useState(false);
  const [testLines, setTestLines] = useState("");
  const [testResult, setTestResult] = useState<any>(null);
  const [editParser, setEditParser] = useState<any>(null);
  const [aiHint, setAiHint] = useState("");
  const [aiRefineText, setAiRefineText] = useState("");
  const [aiResult, setAiResult] = useState<any>(null);
  // timestampField/Format aren't in the manual form; carry AI-suggested values
  // through to Save so the generated parser keeps its event-time extraction.
  const [aiExtras, setAiExtras] = useState<{ timestampField?: string; timestampFormat?: string; description?: string }>({});
  const [reparseResult, setReparseResult] = useState<any>(null);
  const { isAdmin, isSuperAdmin } = useRole();
  // B47-P2-02: deliberate global authoring — superadmin only, explicit
  // acknowledgement, and the server enforces both again.
  const [globalScope, setGlobalScope] = useState(false);
  // Policy propagation (tenant hierarchy, phase 2b): the two switches an owner sets, offered only where the workspace has tenants below it.
  const [propagation, setPropagation] = useState({ appliesToChildren: false, childMayDisable: false });
  const { hasDescendants } = usePropagationScope();
  const [formData, setFormData] = useState({
    name: "", description: "", priority: 100, detectRegex: "", detectContains: "",
    defaultSource: "", defaultCategory: "", defaultLevel: "info",
    fieldRules: '[\n  { "field": "sourceIp", "regex": "src=([\\\\d.]+)", "group": 1 },\n  { "field": "message", "regex": "msg=\\"([^\\"]+)\\"", "group": 1 }\n]',
  });

  const queryClient = useQueryClient();
  const { toast } = useToast();

  const [packOpen, setPackOpen] = useState(false);
  const { data: parsers = [], isLoading, isError: parsersError } = useQuery<any[]>({
    queryKey: ["/api/custom-parsers"],
    retry: 1,
  });

  const { data: stats } = useQuery<any>({
    queryKey: ["/api/custom-parsers/stats"],
  });

  const createMutation = useMutation({
    mutationFn: (data: any) => apiJson("/api/custom-parsers", "POST", data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/custom-parsers"] });
      void queryClient.invalidateQueries({ queryKey: ["/api/custom-parsers/stats"] });
      toast({ title: "Parser created and hot-loaded" });
      setShowCreate(false);
      resetForm();
    },
    onError: (e: any) => toast({ title: "Failed", description: e?.message || 'Operation failed', variant: "destructive" }),
  });

  // A saved parser could only be deleted and re-typed: the list had no edit and
  // no off switch, though the server has always had PATCH for both.
  const updateMutation = useMutation({
    mutationFn: ({ id, data }: { id: string; data: any }) => apiJson(`/api/custom-parsers/${id}`, "PATCH", data),
    onSuccess: (_d, vars) => {
      void queryClient.invalidateQueries({ queryKey: ["/api/custom-parsers"] });
      void queryClient.invalidateQueries({ queryKey: ["/api/custom-parsers/stats"] });
      if (vars.data && Object.keys(vars.data).length === 1 && "isEnabled" in vars.data) {
        toast({ title: vars.data.isEnabled ? "Parser enabled" : "Parser disabled" });
      } else {
        toast({ title: "Parser updated and hot-loaded" });
        setShowCreate(false);
        resetForm();
      }
    },
    onError: (e: any) => toast({ title: "Failed", description: e?.message || "Operation failed", variant: "destructive" }),
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => apiJson(`/api/custom-parsers/${id}`, "DELETE"),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/custom-parsers"] });
      void queryClient.invalidateQueries({ queryKey: ["/api/custom-parsers/stats"] });
      toast({ title: "Parser deleted" });
    },
    onError: (e: any) => toast({ title: "Failed", description: e?.message || "Failed to delete parser", variant: "destructive" }),
  });

  // A child's opt-out of an inherited parser (where the owner allows it).
  const optOutMutation = useMutation({
    mutationFn: ({ id, optOut }: { id: string; optOut: boolean }) =>
      apiJson(`/api/custom-parsers/${id}/opt-out`, optOut ? "POST" : "DELETE", optOut ? { reason: "opted out from the parsers page" } : undefined),
    onSuccess: (_d, vars) => {
      void queryClient.invalidateQueries({ queryKey: ["/api/custom-parsers"] });
      void queryClient.invalidateQueries({ queryKey: ["/api/custom-parsers/stats"] });
      toast({ title: vars.optOut ? "Opted out" : "Opted back in", description: vars.optOut ? "This inherited parser stops parsing your tenant's events at the engine's next refresh (within a minute)." : "This inherited parser parses your tenant's events again at the engine's next refresh." });
    },
    onError: (e: any) => toast({ title: "Failed", description: e?.message || "Could not change the opt-out", variant: "destructive" }),
  });

  const testMutation = useMutation({
    mutationFn: (data: any) => apiJson("/api/custom-parsers/test", "POST", data),
    onSuccess: (data: any) => setTestResult(data),
    onError: (e: any) => toast({ title: "Test failed", description: e?.message || 'Operation failed', variant: "destructive" }),
  });

  const aiGenerateMutation = useMutation({
    mutationFn: (data: any) => apiJson("/api/custom-parsers/ai-generate", "POST", data),
    onSuccess: (data: any) => {
      setAiResult(data);
      const p = data?.parser;
      if (p) {
        setFormData(f => ({
          ...f,
          name: p.name || f.name,
          description: p.description || f.description,
          detectRegex: p.detectRegex || "",
          detectContains: p.detectContains || "",
          defaultSource: p.defaultSource || "",
          defaultCategory: p.defaultCategory || "",
          defaultLevel: p.defaultLevel || "info",
          fieldRules: JSON.stringify(p.fieldRules || [], null, 2),
        }));
        setAiExtras({ timestampField: p.timestampField, timestampFormat: p.timestampFormat, description: p.description });
        toast({
          title: data.success ? "Parser drafted by AI" : "AI draft needs fixes",
          description: data.success
            ? `Matched ${data.validation?.matchedLines}/${data.validation?.totalLines} sample lines — review, test, then save.`
            : "The draft failed validation — see the errors below and hand-fix before saving.",
          variant: data.success ? undefined : "destructive",
        });
      } else {
        toast({ title: "Generation failed", description: data?.error || "No parser produced", variant: "destructive" });
      }
    },
    onError: (e: any) => toast({ title: "Generation failed", description: e?.message || "Operation failed", variant: "destructive" }),
  });

  // Retroactive backfill: re-run the parser chain (custom parsers included)
  // over logs already stored, repairing extracted fields in place. Dry-run
  // first; `apply` only offered after a dry run reports changes. Admin-gated
  // server-side (POST /api/logs/reparse).
  const reparseMutation = useMutation({
    mutationFn: (apply: boolean) => apiJson("/api/logs/reparse", "POST", { apply }),
    onSuccess: (data: any) => {
      setReparseResult(data);
      if (data?.applied > 0) toast({ title: `Backfilled ${data.applied} stored logs with the current parsers` });
      else if (data?.dryRun && data?.changed === 0) toast({ title: "Nothing to backfill", description: "Stored logs already match the current parser output." });
    },
    onError: (e: any) => toast({ title: "Backfill failed", description: e?.message || "Operation failed (admin role required)", variant: "destructive" }),
  });

  const resetForm = () => {
    setFormData({ name: "", description: "", priority: 100, detectRegex: "", detectContains: "",
      defaultSource: "", defaultCategory: "", defaultLevel: "info",
      fieldRules: '[\n  { "field": "sourceIp", "regex": "src=([\\\\d.]+)", "group": 1 },\n  { "field": "message", "regex": "msg=\\"([^\\"]+)\\"", "group": 1 }\n]' });
    setEditParser(null);
    setTestResult(null);
    setSuggestNotes([]);
    setRulesAsJson(false);
    setTestLines("");
    setGlobalScope(false);
    setPropagation({ appliesToChildren: false, childMayDisable: false });
    setAiHint("");
    setAiRefineText("");
    setAiResult(null);
    setAiExtras({});
  };

  // The field rules live in formData.fieldRules as JSON text (what the AI draft,
  // the test and the save all read). The table below is a view of that text:
  // every edit re-serialises it, and "Edit as JSON" shows the same thing raw.
  const ruleRows: any[] | null = (() => {
    try { const v = JSON.parse(formData.fieldRules); return Array.isArray(v) ? v : null; } catch { return null; }
  })();
  const setRuleRows = (rows: any[]) => setFormData(f => ({ ...f, fieldRules: JSON.stringify(rows, null, 2) }));
  const patchRule = (i: number, patch: Record<string, unknown>) => {
    if (!ruleRows) return;
    setRuleRows(ruleRows.map((r, idx) => {
      if (idx !== i) return r;
      const next: Record<string, unknown> = { ...r, ...patch };
      for (const k of Object.keys(next)) if (next[k] === undefined) delete next[k];
      return next;
    }));
  };
  const sampleLines = testLines.split("\n").map(l => l.trim()).filter(Boolean);
  /** What a rule pulls out of the first sample line, as you type — no round trip. */
  const previewOf = (r: any): { text: string; ok: boolean } | null => {
    if (!sampleLines[0]) return null;
    if (r?.regex === undefined || r.regex === "") return r?.value !== undefined && r.value !== "" ? { text: String(r.value), ok: true } : null;
    try {
      const m = new RegExp(String(r.regex)).exec(sampleLines[0].slice(0, 2000));
      if (!m) return { text: "no match in the first sample", ok: false };
      const v = m[typeof r.group === "number" ? r.group : 1] ?? m[0];
      return v === undefined || v === "" ? { text: "matched, but the group is empty", ok: false } : { text: String(v).slice(0, 120), ok: true };
    } catch { return { text: "not a valid pattern", ok: false }; }
  };
  const [suggestNotes, setSuggestNotes] = useState<string[]>([]);
  const [rulesAsJson, setRulesAsJson] = useState(false);
  /** A first draft worked out from the samples themselves (shared/parserSuggest.ts) — no AI model needed. */
  const handleSuggest = () => {
    if (sampleLines.length === 0) {
      return toast({ title: "Paste sample log lines first", description: "The draft is worked out from the samples.", variant: "destructive" });
    }
    const s = suggestParserFromSamples(sampleLines);
    setSuggestNotes(s.notes);
    if (s.fieldRules.length === 0 && !s.detectContains) return;
    setFormData(f => ({
      ...f,
      detectContains: s.detectContains,
      detectRegex: s.detectRegex,
      fieldRules: JSON.stringify(s.fieldRules, null, 2),
    }));
    setRulesAsJson(false);
    setTestResult(null);
  };
  const startEdit = (p: any) => {
    setEditParser(p);
    setShowCreate(true);
    setTestResult(null);
    setSuggestNotes([]);
    setRulesAsJson(false);
    setGlobalScope(false);
    setPropagation({ appliesToChildren: p.appliesToChildren === true, childMayDisable: p.childMayDisable === true });
    setAiExtras({ timestampField: p.timestampField ?? undefined, timestampFormat: p.timestampFormat ?? undefined });
    setFormData({
      name: p.name ?? "", description: p.description ?? "", priority: p.priority ?? 100,
      detectRegex: p.detectRegex ?? "", detectContains: p.detectContains ?? "",
      defaultSource: p.defaultSource ?? "", defaultCategory: p.defaultCategory ?? "", defaultLevel: p.defaultLevel ?? "info",
      fieldRules: JSON.stringify(Array.isArray(p.fieldRules) ? p.fieldRules : [], null, 2),
    });
  };
  /** Why Save is off, in words — it used to be a greyed button with no reason given. */
  const saveBlocker: string | null =
    !formData.name.trim() ? "Give the parser a name."
    : !formData.detectContains.trim() && !formData.detectRegex.trim() ? "Say which lines it is for: fill in \"Lines containing\" (or a detection regex)."
    : ruleRows === null ? "The field rules are not valid JSON."
    : ruleRows.length === 0 ? "Add at least one field to extract."
    : ruleRows.some((r) => !r || typeof r.field !== "string" || !r.field.trim()) ? "Every field needs a name."
    : null;

  const handleSave = () => {
    try {
      const rules = JSON.parse(formData.fieldRules);
      if (editParser?.id) {
        updateMutation.mutate({ id: editParser.id, data: {
          ...formData,
          fieldRules: rules,
          ...(aiExtras.timestampField ? { timestampField: aiExtras.timestampField } : {}),
          ...(aiExtras.timestampFormat ? { timestampFormat: aiExtras.timestampFormat } : {}),
          ...(editParser.tenantId == null ? {} : propagation),
        } });
        return;
      }
      createMutation.mutate({
        ...formData,
        fieldRules: rules,
        ...(aiExtras.timestampField ? { timestampField: aiExtras.timestampField } : {}),
        ...(aiExtras.timestampFormat ? { timestampFormat: aiExtras.timestampFormat } : {}),
        // Global scope requires the explicit acknowledgement; the server
        // re-checks superadmin + confirmGlobal regardless.
        ...(globalScope ? { scope: "global", confirmGlobal: true } : propagation),
      });
    } catch {
      toast({ title: "Invalid JSON in field rules", variant: "destructive" });
    }
  };

  const handleAiGenerate = () => {
    const lines = testLines.split("\n").map(l => l.trim()).filter(Boolean).slice(0, 20);
    if (lines.length === 0) {
      return toast({ title: "Paste sample log lines first", description: "The AI drafts the parser from the sample lines box below.", variant: "destructive" });
    }
    setAiResult(null);
    aiGenerateMutation.mutate({ sampleLines: lines, ...(aiHint.trim() ? { hint: aiHint.trim() } : {}) });
  };

  // Iterative refinement: send the CURRENT form state plus the analyst's change
  // request — "also extract the sensor id", "map action deny→blocked" — and the
  // AI revises the draft instead of starting over.
  const handleAiRefine = () => {
    const lines = testLines.split("\n").map(l => l.trim()).filter(Boolean).slice(0, 20);
    if (lines.length === 0) {
      return toast({ title: "Paste sample log lines first", description: "Refinement re-tests the revised parser against your samples.", variant: "destructive" });
    }
    if (!aiRefineText.trim()) {
      return toast({ title: "Describe what to change", description: "e.g. 'also extract the ComputerName and SensorId fields'", variant: "destructive" });
    }
    let rules: any = [];
    try { rules = JSON.parse(formData.fieldRules); } catch {
      return toast({ title: "Invalid JSON in field rules", description: "Fix the field rules JSON before refining.", variant: "destructive" });
    }
    const currentParser = {
      ...(formData.name ? { name: formData.name } : {}),
      ...(formData.description ? { description: formData.description } : {}),
      ...(formData.detectRegex ? { detectRegex: formData.detectRegex } : {}),
      ...(formData.detectContains ? { detectContains: formData.detectContains } : {}),
      fieldRules: rules,
      ...(formData.defaultSource ? { defaultSource: formData.defaultSource } : {}),
      ...(formData.defaultCategory ? { defaultCategory: formData.defaultCategory } : {}),
      ...(formData.defaultLevel ? { defaultLevel: formData.defaultLevel } : {}),
      ...(aiExtras.timestampField ? { timestampField: aiExtras.timestampField } : {}),
      ...(aiExtras.timestampFormat ? { timestampFormat: aiExtras.timestampFormat } : {}),
    };
    setAiResult(null);
    aiGenerateMutation.mutate({ sampleLines: lines, hint: aiRefineText.trim(), currentParser });
    setAiRefineText("");
  };

  const handleTest = () => {
    try {
      const rules = JSON.parse(formData.fieldRules);
      const lines = testLines.split("\n").filter(l => l.trim());
      if (lines.length === 0) return toast({ title: "Enter sample log lines to test", variant: "destructive" });
      testMutation.mutate({ config: { detectRegex: formData.detectRegex, detectContains: formData.detectContains, fieldRules: rules, defaultSource: formData.defaultSource, defaultCategory: formData.defaultCategory, defaultLevel: formData.defaultLevel }, sampleLines: lines });
    } catch {
      toast({ title: "Invalid JSON in field rules", variant: "destructive" });
    }
  };

  return (
    <Card className="mt-6">
      <CardHeader>
        <div className="flex items-center justify-between">
          <div>
            <CardTitle className="flex items-center gap-2">
              <Code className="h-5 w-5" />
              Custom Parsers
            </CardTitle>
            <CardDescription>
              Create regex-based parsers for any log format.{" "}
              {stats?.scope === "tenant" ? (
                <>
                  {stats.tenantParserCount} custom parser{stats.tenantParserCount === 1 ? "" : "s"} active for this tenant
                  {stats.effectiveGlobalParserCount > 0 && (
                    <>, {stats.effectiveGlobalParserCount} platform-global parser{stats.effectiveGlobalParserCount === 1 ? " also applies" : "s also apply"}</>
                  )}
                  {(stats.inheritedParserCount ?? 0) > 0 && (
                    <span data-testid="text-parsers-inherited">, {stats.inheritedParserCount} inherited from the parent tenant also appl{stats.inheritedParserCount === 1 ? "ies" : "y"}</span>
                  )}.
                </>
              ) : stats?.scope === "platform" ? (
                <>{stats.loaded} parser{stats.loaded === 1 ? "" : "s"} compiled platform-wide, {stats.overrides?.length ?? 0} built-in override{(stats.overrides?.length ?? 0) === 1 ? "" : "s"}.</>
              ) : null}
            </CardDescription>
          </div>
          <div className="flex items-center gap-2">
            <Button size="sm" variant="outline" onClick={() => setPackOpen(true)} data-testid="btn-share-parsers"
              title="Export parsers and rules as one signed file, or import a pack into this tenant or many at once">
              <Share2 className="h-4 w-4 mr-1" />
              Share
            </Button>
            <Button size="sm" onClick={() => { resetForm(); setShowCreate(!showCreate); }}>
              <Plus className="h-4 w-4 mr-1" />
              {showCreate ? "Cancel" : "New Parser"}
            </Button>
            <ContentPackDialog open={packOpen} onOpenChange={setPackOpen} />
          </div>
        </div>
      </CardHeader>
      <CardContent>
        {showCreate && (
          <div className="border rounded-lg p-4 mb-4 space-y-3 bg-muted/30">
            <p className="text-sm font-medium" data-testid="text-parser-form-title">{editParser ? `Edit parser: ${editParser.name}` : "New parser"}</p>
            {/* Step 1 is the samples: everything below — the draft, the live
                previews beside each field, the test — reads from this box. */}
            <div>
              <label className="text-sm font-medium" htmlFor="parser-sample-lines">1. Paste a few sample log lines</label>
              <Textarea id="parser-sample-lines" rows={4} value={testLines} onChange={e => setTestLines(e.target.value)} placeholder="Paste sample log lines here, one per line" className="font-mono text-xs" data-testid="textarea-parser-samples" />
              <div className="flex flex-wrap items-center gap-2 mt-2">
                <Button size="sm" variant="secondary" onClick={handleSuggest} disabled={sampleLines.length === 0} data-testid="button-suggest-parser">
                  <Wand2 className="h-4 w-4 mr-1" /> Suggest fields from these samples
                </Button>
                <span className="text-xs text-muted-foreground">Reads key=value, JSON and plain text. No AI model needed — review what it proposes, then test.</span>
              </div>
              {suggestNotes.length > 0 && (
                <ul className="mt-2 text-xs text-muted-foreground list-disc pl-5" data-testid="list-suggest-notes">
                  {suggestNotes.map((n, i) => <li key={i}>{n}</li>)}
                </ul>
              )}
            </div>
            <div className="border rounded-lg p-3 space-y-2 bg-primary/5">
              <p className="text-sm font-medium flex items-center gap-1.5"><Sparkles className="h-4 w-4" /> Generate with AI</p>
              <p className="text-xs text-muted-foreground">
                With sample lines pasted above, the assigned AI model drafts the whole parser — detection regex, field extraction (including custom fields), and timestamp format. The draft is safety-checked and dry-run against your samples; nothing is saved until you review and click Save &amp; Deploy.
              </p>
              <Input value={aiHint} onChange={e => setAiHint(e.target.value)} placeholder="Optional context, e.g. 'Fortinet-like firewall from vendor X, extract rule name and session id'" className="text-sm" />
              <Button size="sm" variant="secondary" onClick={handleAiGenerate} disabled={aiGenerateMutation.isPending || !testLines.trim()}>
                {aiGenerateMutation.isPending ? <><Loader2 className="h-4 w-4 animate-spin mr-1" /> Generating…</> : <><Sparkles className="h-4 w-4 mr-1" /> Generate with AI</>}
              </Button>
              {!testLines.trim() && <p className="text-xs text-muted-foreground">Paste sample log lines above to enable generation.</p>}
              {aiResult?.parser && (
                <div className="border rounded p-2 bg-background space-y-1">
                  <p className="text-xs">
                    <span className="font-medium">{aiResult.success ? "Draft validated" : "Draft needs fixes"}</span>
                    {aiResult.validation && <> — matched {aiResult.validation.matchedLines}/{aiResult.validation.totalLines} sample lines{aiResult.modelUsed ? ` · ${aiResult.modelUsed}` : ""}{aiResult.repaired ? " · auto-repaired once" : ""}</>}
                  </p>
                  {aiResult.explanation && <p className="text-xs text-muted-foreground">{aiResult.explanation}</p>}
                  {aiResult.validation && Object.keys(aiResult.validation.fieldCoverage || {}).length > 0 && (
                    <p className="text-xs text-muted-foreground">
                      Field coverage: {Object.entries(aiResult.validation.fieldCoverage).map(([f, n]) => `${f} ${n}/${aiResult.validation.matchedLines}`).join(", ")}
                    </p>
                  )}
                  {(aiResult.validation?.errors || []).map((w: string, i: number) => <p key={`e${i}`} className="text-xs text-red-500">✗ {w}</p>)}
                  {(aiResult.validation?.warnings || []).map((w: string, i: number) => <p key={`w${i}`} className="text-xs text-amber-500">⚠ {w}</p>)}
                </div>
              )}
              {formData.detectRegex && (
                <div className="flex gap-2 items-center pt-1">
                  <Input
                    value={aiRefineText}
                    onChange={e => setAiRefineText(e.target.value)}
                    onKeyDown={e => { if (e.key === "Enter" && aiRefineText.trim()) handleAiRefine(); }}
                    placeholder="Ask for changes, e.g. 'also extract SensorId and ComputerName' or 'map action deny to blocked'"
                    className="text-sm"
                  />
                  <Button size="sm" variant="secondary" onClick={handleAiRefine} disabled={aiGenerateMutation.isPending || !aiRefineText.trim() || !testLines.trim()}>
                    {aiGenerateMutation.isPending ? <Loader2 className="h-4 w-4 animate-spin" /> : "Refine"}
                  </Button>
                </div>
              )}
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div><label className="text-sm font-medium">Name</label><Input value={formData.name} onChange={e => setFormData(f => ({...f, name: e.target.value}))} placeholder="My Custom Parser" /></div>
              <div><label className="text-sm font-medium">Priority (lower = first)</label><NumberInput value={formData.priority} onValueChange={v => setFormData(f => ({...f, priority: v}))} fallback={100} /></div>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="text-sm font-medium">2. Which lines is it for? Lines containing…</label>
                <Input value={formData.detectContains} onChange={e => setFormData(f => ({...f, detectContains: e.target.value}))} placeholder="ACMEPAY" className="font-mono text-sm" data-testid="input-parser-contains" />
                {sampleLines.length > 0 && (formData.detectContains.trim() || formData.detectRegex.trim()) && (() => {
                  let rx: RegExp | null = null;
                  try { rx = formData.detectRegex.trim() ? new RegExp(formData.detectRegex) : null; } catch { rx = null; }
                  const hit = sampleLines.filter(l => (!formData.detectContains.trim() || l.includes(formData.detectContains.trim())) && (!rx || rx.test(l.slice(0, 2000)))).length;
                  return <p className={`text-xs mt-1 ${hit === sampleLines.length ? "text-green-600" : "text-amber-600"}`} data-testid="text-parser-detect-coverage">Matches {hit} of your {sampleLines.length} sample line{sampleLines.length === 1 ? "" : "s"}.</p>;
                })()}
              </div>
              <div>
                <label className="text-sm font-medium">…and/or matching this regex <span className="font-normal text-muted-foreground">(optional)</span></label>
                <Input value={formData.detectRegex} onChange={e => setFormData(f => ({...f, detectRegex: e.target.value}))} placeholder="logid=\\d+.*devname=" className="font-mono text-sm" data-testid="input-parser-detect-regex" />
              </div>
            </div>
            <div className="grid grid-cols-3 gap-3">
              <div><label className="text-sm font-medium">Default Source</label><Input value={formData.defaultSource} onChange={e => setFormData(f => ({...f, defaultSource: e.target.value}))} placeholder="custom-device" /></div>
              <div><label className="text-sm font-medium">Default Category</label><Input value={formData.defaultCategory} onChange={e => setFormData(f => ({...f, defaultCategory: e.target.value}))} placeholder="firewall" /></div>
              <div><label className="text-sm font-medium">Default Level</label>
                <Select value={formData.defaultLevel} onValueChange={v => setFormData(f => ({...f, defaultLevel: v}))}>
                  <SelectTrigger><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="error">Error</SelectItem>
                    <SelectItem value="warn">Warn</SelectItem>
                    <SelectItem value="info">Info</SelectItem>
                    <SelectItem value="debug">Debug</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>
            <div>
              <div className="flex items-center justify-between">
                <label className="text-sm font-medium">3. Fields to extract</label>
                <Button size="sm" variant="ghost" className="h-7 text-xs" onClick={() => setRulesAsJson(v => !v)} data-testid="button-parser-rules-json">
                  {rulesAsJson ? "Back to the table" : "Edit as JSON"}
                </Button>
              </div>
              {rulesAsJson ? (
                <Textarea rows={8} value={formData.fieldRules} onChange={e => setFormData(f => ({...f, fieldRules: e.target.value}))} className="font-mono text-xs" data-testid="textarea-parser-rules-json" />
              ) : ruleRows === null ? (
                <p className="text-xs text-red-500">The field rules are not valid JSON — open "Edit as JSON" to fix them.</p>
              ) : (
                <div className="space-y-2" data-testid="table-parser-rules">
                  <datalist id="parser-field-names">
                    {PARSER_STANDARD_FIELDS.map(f => <option key={f} value={f} />)}
                  </datalist>
                  {ruleRows.length > 0 && (
                    <div className="grid grid-cols-[11rem_minmax(0,1fr)_4rem_2rem] gap-2 text-xs text-muted-foreground">
                      <span>Field <span title="A standard column (sourceIp, user, action, message …) or any name of your own — custom names become searchable fields.">ⓘ</span></span>
                      <span>Pattern — the part in (parentheses) is the value</span>
                      <span>Group</span>
                      <span />
                    </div>
                  )}
                  {ruleRows.map((r: any, i: number) => {
                    const fixed = r?.regex === undefined && r?.value !== undefined;
                    const pv = previewOf(r);
                    return (
                      <div key={i} data-testid={`row-parser-rule-${i}`}>
                        <div className="grid grid-cols-[11rem_minmax(0,1fr)_4rem_2rem] gap-2 items-center">
                          <Input list="parser-field-names" value={r?.field ?? ""} onChange={e => patchRule(i, { field: e.target.value })} placeholder="field name" className="text-sm" aria-label={`Field name ${i + 1}`} />
                          {fixed ? (
                            <Input value={String(r.value ?? "")} onChange={e => patchRule(i, { value: e.target.value })} placeholder="fixed value" className="text-sm" aria-label={`Fixed value ${i + 1}`} />
                          ) : (
                            <Input value={String(r?.regex ?? "")} onChange={e => patchRule(i, { regex: e.target.value })} placeholder={'src=([\\d.]+)'} className="font-mono text-sm" aria-label={`Pattern ${i + 1}`} />
                          )}
                          <Input type="number" min={0} max={20} value={fixed ? "" : String(r?.group ?? 1)} disabled={fixed} onChange={e => patchRule(i, { group: Math.max(0, Math.min(20, parseInt(e.target.value, 10) || 0)) })} className="text-sm" aria-label={`Capture group ${i + 1}`} />
                          <Button size="sm" variant="ghost" className="h-8 w-8 p-0" aria-label={`Remove field ${i + 1}`} onClick={() => setRuleRows(ruleRows.filter((_: any, idx: number) => idx !== i))}>
                            <Trash2 className="h-4 w-4 text-red-500" />
                          </Button>
                        </div>
                        <div className="flex items-center gap-3 pl-[11.5rem] mt-0.5">
                          {pv && <span className={`text-xs font-mono ${pv.ok ? "text-green-600" : "text-amber-600"}`} data-testid={`text-parser-rule-preview-${i}`}>{pv.ok ? "→ " : ""}{pv.text}</span>}
                          <button type="button" className="text-xs text-muted-foreground underline-offset-2 hover:underline" onClick={() => patchRule(i, fixed ? { value: undefined, regex: "", group: 1 } : { regex: undefined, group: undefined, value: "" })}>
                            {fixed ? "extract with a pattern instead" : "use a fixed value instead"}
                          </button>
                        </div>
                      </div>
                    );
                  })}
                  <Button size="sm" variant="outline" onClick={() => setRuleRows([...ruleRows, { field: "", regex: "", group: 1 }])} data-testid="button-parser-add-field">
                    <Plus className="h-4 w-4 mr-1" /> Add field
                  </Button>
                </div>
              )}
            </div>
            {hasDescendants && !globalScope && (
              <PropagationSwitches kind="parser" value={propagation} onChange={setPropagation} />
            )}
            {isSuperAdmin && (
              <div className={`border rounded-md p-3 ${globalScope ? "border-amber-500 bg-amber-500/5" : ""}`}>
                <label className="flex items-start gap-2 text-sm cursor-pointer">
                  <input
                    type="checkbox"
                    className="mt-0.5"
                    checked={globalScope}
                    onChange={(e) => setGlobalScope(e.target.checked)}
                    data-testid="checkbox-global-parser"
                  />
                  <span>
                    <span className="font-medium">Platform-global parser (superadmin)</span>
                    <span className="block text-xs text-muted-foreground mt-0.5">
                      Runs against <span className="font-semibold text-amber-600 dark:text-amber-400">every tenant's</span> log
                      stream, ahead of built-in parsers. Only tick this for a rule genuinely meant for all tenants —
                      the creation is audit-logged.
                    </span>
                  </span>
                </label>
              </div>
            )}
            <div className="flex gap-2">
              <Button size="sm" variant="outline" onClick={handleTest} disabled={testMutation.isPending}>
                {testMutation.isPending ? <><Loader2 className="h-4 w-4 animate-spin mr-1" /> Testing...</> : "Test Parser"}
              </Button>
              <Button size="sm" onClick={handleSave} disabled={createMutation.isPending || updateMutation.isPending || saveBlocker !== null} data-testid="button-save-parser">
                {createMutation.isPending || updateMutation.isPending ? <><Loader2 className="h-4 w-4 animate-spin mr-1" /> Saving...</> : editParser ? "Save changes" : "Save & Deploy"}
              </Button>
              {saveBlocker && <span className="text-xs text-muted-foreground self-center" data-testid="text-parser-save-blocker">{saveBlocker}</span>}
            </div>
            {testResult && (
              <div className="border rounded p-3 bg-background">
                {(() => {
                  const results: any[] = Array.isArray(testResult.results) ? testResult.results : [];
                  const hit = results.filter(Boolean).length;
                  return (
                    <>
                      <p className="text-sm font-medium mb-2" data-testid="text-parser-test-summary">
                        Parsed {hit} of {results.length} sample line{results.length === 1 ? "" : "s"}
                        {hit < results.length && <span className="font-normal text-amber-600"> — the rest are not matched by "which lines is it for", so this parser leaves them alone</span>}
                      </p>
                      {(testResult.errors || []).map((e: string, i: number) => <p key={`te${i}`} className="text-xs text-red-500">✗ {e}</p>)}
                      {results.some((r) => r?.action) && (
                        <p className="text-xs text-muted-foreground mb-1">These are the values as they will be stored. <span className="font-mono">action</span> is normalised (deny, denied and drop all become <span className="font-mono">block</span>), so write rules against what you see here.</p>
                      )}
                      <div className="space-y-2 max-h-72 overflow-y-auto">
                        {results.map((r, i) => (
                          <div key={i} className="border rounded p-2" data-testid={`row-parser-test-${i}`}>
                            <p className="text-xs font-mono text-muted-foreground truncate" title={sampleLines[i] ?? ""}>{sampleLines[i] ?? `line ${i + 1}`}</p>
                            {r ? (
                              <div className="flex flex-wrap gap-1 mt-1">
                                {([["source", r.source], ["category", r.category], ["level", r.level], ["sourceIp", r.sourceIp], ["destinationIp", r.destinationIp], ["user", r.user], ["action", r.action], ["hostname", r.hostname], ["port", r.port], ["protocol", r.protocol], ["message", r.message]] as [string, unknown][])
                                  .filter(([, v]) => v !== undefined && v !== null && v !== "")
                                  .map(([k, v]) => <span key={k} className="rounded bg-secondary px-1.5 py-0.5 text-xs font-mono"><span className="text-muted-foreground">{k}:</span> {String(v).slice(0, 80)}</span>)}
                                {/* Plain spans, not Badge: Badge upper-cases its text, and a value's case is part of the value. */}
                                {Object.entries(r.fields ?? {}).map(([k, v]) => <span key={`f-${k}`} className="rounded border px-1.5 py-0.5 text-xs font-mono"><span className="text-muted-foreground">{k}:</span> {String(v).slice(0, 80)}</span>)}
                              </div>
                            ) : (
                              <p className="text-xs text-amber-600 mt-1">Not matched — this parser will not touch this line.</p>
                            )}
                          </div>
                        ))}
                      </div>
                    </>
                  );
                })()}
              </div>
            )}
          </div>
        )}

        {isLoading ? (
          <div className="text-center py-4"><Loader2 className="h-5 w-5 animate-spin mx-auto" /></div>
        ) : parsersError ? (
          <p className="text-center py-4 text-red-500 text-sm">Failed to load custom parsers. Please refresh.</p>
        ) : parsers.length === 0 ? (
          <p className="text-center py-4 text-muted-foreground">No custom parsers yet. Click "New Parser" to create one.</p>
        ) : (
          <div className="space-y-2">
            {parsers.map((p: any) => (
              <div key={p.id} className="flex items-center justify-between border rounded-lg p-3">
                <div>
                  <span className="font-medium text-sm">{p.name}</span>
                  <span className="text-xs text-muted-foreground ml-2">priority: {p.priority}</span>
                  {p.tenantId == null && (
                    <Badge variant="outline" className="ml-2 text-xs border-amber-500 text-amber-600 dark:text-amber-400" title="Platform-global: runs against every tenant's log stream; superadmin-managed">
                      Global
                    </Badge>
                  )}
                  {p.isEnabled === false && <Badge variant="secondary" className="ml-2 text-xs">Disabled</Badge>}
                  {p.inherited && <span className="ml-2 inline-flex gap-1"><InheritedBadge id={p.id} from={p.inheritedFrom} optedOut={p.optedOut} kind="parser" /></span>}
                  {!p.inherited && p.appliesToChildren && <span className="ml-2"><PropagatedBadge id={p.id} reaches={p.inheritedBy} optOutCount={p.optOutCount} childMayDisable={p.childMayDisable} /></span>}
                  <p className="text-xs text-muted-foreground font-mono mt-1">detect: {p.detectRegex?.substring(0, 60)}</p>
                  {p.matchCount > 0 && <p className="text-xs text-green-600 mt-0.5">{p.matchCount} matches</p>}
                </div>
                {/* Global rows are superadmin-managed; tenants see them (they run
                    on their stream) but cannot delete them. An inherited row is the
                    parent's: read-only here, with an opt-out where the parent allows it. */}
                {p.inherited ? (
                  <div className="inline-flex items-center gap-2" data-testid={`row-readonly-${p.id}`}>
                    <span className="text-xs text-muted-foreground">Read-only</span>
                    {p.childMayDisable && <OptOutButton id={p.id} optedOut={p.optedOut === true} pending={optOutMutation.isPending} onToggle={(optOut) => optOutMutation.mutate({ id: p.id, optOut })} />}
                  </div>
                ) : (p.tenantId != null || isSuperAdmin) && (
                <div className="inline-flex items-center gap-1">
                <Switch
                  checked={p.isEnabled !== false}
                  onCheckedChange={(v) => updateMutation.mutate({ id: p.id, data: { isEnabled: v } })}
                  disabled={updateMutation.isPending && updateMutation.variables?.id === p.id}
                  aria-label={`${p.isEnabled === false ? "Enable" : "Disable"} parser ${p.name}`}
                  data-testid={`switch-parser-enabled-${p.id}`}
                />
                <Button size="sm" variant="ghost" aria-label={`Edit parser ${p.name}`} onClick={() => startEdit(p)} data-testid={`button-edit-parser-${p.id}`}>
                  <Edit className="h-4 w-4" />
                </Button>
                <Button size="sm" variant="ghost" aria-label={`Delete parser ${p.id}`} onClick={() => { if (confirm(p.tenantId == null ? "Delete this PLATFORM-GLOBAL parser? It runs for every tenant." : "Delete this parser?")) deleteMutation.mutate(p.id); }} disabled={deleteMutation.isPending && deleteMutation.variables === p.id}>
                  <Trash2 className="h-4 w-4 text-red-500" />
                </Button>
                </div>
                )}
              </div>
            ))}
          </div>
        )}

        {isAdmin && parsers.length > 0 && (
          <div className="mt-4 border rounded-lg p-3 space-y-2">
            <p className="text-sm font-medium flex items-center gap-1.5"><RefreshCw className="h-4 w-4" /> Backfill stored logs</p>
            <p className="text-xs text-muted-foreground">
              Re-run the parser chain — your custom parsers included — over logs already in storage, repairing extracted fields in place. Useful right after adding a parser for a source you were already collecting: historical events gain the new fields too. Dry run first; nothing is written until you apply.
            </p>
            <div className="flex gap-2">
              <Button size="sm" variant="outline" onClick={() => { setReparseResult(null); reparseMutation.mutate(false); }} disabled={reparseMutation.isPending}>
                {reparseMutation.isPending ? <><Loader2 className="h-4 w-4 animate-spin mr-1" /> Working…</> : "Preview (dry run)"}
              </Button>
              {reparseResult?.dryRun && reparseResult?.changed > 0 && (
                <Button size="sm" onClick={() => reparseMutation.mutate(true)} disabled={reparseMutation.isPending}>
                  Apply to {reparseResult.changed} row{reparseResult.changed === 1 ? "" : "s"}
                </Button>
              )}
            </div>
            {reparseResult && (
              <div className="text-xs text-muted-foreground space-y-1">
                <p>
                  Scanned {reparseResult.scanned} rows — {reparseResult.changed} would change
                  {reparseResult.applied > 0 ? `, ${reparseResult.applied} updated` : reparseResult.dryRun ? " (dry run, nothing written)" : ""}.
                </p>
                {(reparseResult.sampleChanges || []).slice(0, 5).map((c: any, i: number) => (
                  <p key={i} className="font-mono">{c.field}: {String(c.before ?? "∅")} → {String(c.after ?? "∅")}</p>
                ))}
              </div>
            )}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
