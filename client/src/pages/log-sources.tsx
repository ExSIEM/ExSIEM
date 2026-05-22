import { useState, useCallback } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { Badge } from "@/components/ui/badge";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogFooter, DialogDescription } from "@/components/ui/dialog";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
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
  Copy
} from "lucide-react";
import SIEMNavigation from "@/components/SIEMNavigation";

interface LogSource {
  id: string;
  name: string;
  description?: string;
  sourceType: string;
  parserType?: string;
  listenPort?: number;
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
  paused: "bg-gray-100 text-gray-800 dark:bg-gray-900 dark:text-gray-200",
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
    return <span className="inline-block w-2.5 h-2.5 rounded-full bg-gray-400 shrink-0" title="Source is paused" />;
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
  return <span className="inline-block w-2.5 h-2.5 rounded-full bg-gray-300 shrink-0" />;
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

const CSV_TEMPLATE = `name,description,sourceType,parserType,listenPort
Main Firewall,Primary perimeter firewall,syslog_udp,syslog_rfc5424,5514
Web Server 1,Production web server,syslog_tcp,syslog_rfc3164,5514
API Gateway,Cloud API gateway logs,webhook,auto,
Network Switch,Core network switch,syslog_udp,cef,1514`;

const CSV_FORMAT_INSTRUCTIONS = `
Your CSV file should have these columns:

1. name (required) - A unique name for the log source
2. description (optional) - Brief description of the log source
3. sourceType (required) - One of: ${VALID_SOURCE_TYPES.join(', ')}
4. parserType (optional) - One of: ${VALID_PARSER_TYPES.join(', ')} (default: auto)
5. listenPort (optional) - TCP/UDP port for syslog receivers (default: 5514; use 5514 unless running as root)
`;

interface ParsedLogSource {
  name: string;
  description: string;
  sourceType: string;
  parserType: string;
  listenPort?: number;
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
  { name: "Okta System Log", label: "Okta", endpoint: "https://{yourDomain}.okta.com/api/v1/logs", authType: "api_key", eventsPath: "", timestampField: "published", messageField: "displayMessage", cursorField: "id", cursorParam: "since" },
  { name: "Microsoft Defender 365", label: "MS Defender", endpoint: "https://api.security.microsoft.com/api/incidents", authType: "bearer", eventsPath: "value", timestampField: "createdTime", messageField: "incidentName", cursorField: "id", cursorParam: "filter" },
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

export default function LogSources() {
  const [searchQuery, setSearchQuery] = useState("");
  const [isCreateOpen, setIsCreateOpen] = useState(false);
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
  const { isSuperAdmin } = useRole();

  const { data: tenants = [] } = useQuery<{ id: string; name: string }[]>({
    queryKey: ['/api/tenants'],
    enabled: isSuperAdmin,
  });

  const { data: sources = [], isLoading, isError: sourcesError } = useQuery<LogSource[]>({
    queryKey: ['/api/siem/log-sources'],
  });

  const createMutation = useMutation({
    mutationFn: async (data: any) => {
      return apiJson('/api/siem/log-sources', 'POST', data);
    },
    onSuccess: (data: any) => {
      queryClient.invalidateQueries({ queryKey: ['/api/siem/log-sources'] });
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
    },
    onError: (err: any) => {
      toast({ title: "Error", description: err?.message || "Failed to update log source status.", variant: "destructive" });
    }
  });

  const testMutation = useMutation({
    mutationFn: async (id: string) =>
      apiJson<{ success: boolean; accepted: number; message: string }>(`/api/siem/log-sources/${id}/test`, 'POST'),
    onSuccess: (data) => {
      toast({
        title: data.success ? "Test event sent" : "Test event dropped",
        description: data.message,
        variant: data.success ? "default" : "destructive",
      });
    },
    onError: (err: any) => {
      toast({ title: "Test failed", description: err?.message || "Unknown error", variant: "destructive" });
    },
  });

  const rotateTokenMutation = useMutation({
    mutationFn: async (id: string) =>
      apiJson<{ token: string }>(`/api/siem/log-sources/${id}/rotate-token`, 'POST'),
    onSuccess: (data) => {
      navigator.clipboard.writeText(data.token).catch(() => {});
      toast({ title: "Token rotated", description: "New API token copied to clipboard. Update any integrations using the old token." });
      queryClient.invalidateQueries({ queryKey: ['/api/siem/log-sources'] });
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
    const lines = content.trim().split('\n');
    if (lines.length < 2) return [];

    return lines.slice(1).map((line, index) => {
      const values = line.split(',').map(v => v.trim());
      const [name, description, sourceType, parserType, listenPortStr] = values;
      const errors: string[] = [];

      if (!name) errors.push('Name is required');
      if (!sourceType || !VALID_SOURCE_TYPES.includes(sourceType.toLowerCase())) {
        errors.push(`Invalid sourceType. Must be one of: ${VALID_SOURCE_TYPES.join(', ')}`);
      }
      if (parserType && !VALID_PARSER_TYPES.includes(parserType.toLowerCase())) {
        errors.push(`Invalid parserType. Must be one of: ${VALID_PARSER_TYPES.join(', ')}`);
      }

      const listenPort = listenPortStr ? (parseInt(listenPortStr) || undefined) : undefined;

      return {
        name: name || `Row ${index + 2}`,
        description: description || '',
        sourceType: VALID_SOURCE_TYPES.includes(sourceType?.toLowerCase()) ? sourceType.toLowerCase() : 'syslog_udp',
        parserType: parserType?.toLowerCase() || 'auto',
        listenPort,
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

  const downloadTemplate = () => {
    const blob = new Blob([CSV_TEMPLATE], { type: 'text/csv' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'log_sources_template.csv';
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
    })));
  };

  const resetForm = () => {
    setFormData({
      name: "",
      description: "",
      sourceType: "syslog_udp",
      parserType: "auto",
      listenPort: 5514,
      tenantId: "",
      apiEndpoint: "",
      pollIntervalMinutes: 5,
      pollCredentials: null,
    });
  };

  const filteredSources = sources.filter((source: LogSource) => {
    return source.name.toLowerCase().includes(searchQuery.toLowerCase()) ||
           source.description?.toLowerCase().includes(searchQuery.toLowerCase());
  });

  const safeSources = Array.isArray(sources) ? sources : [];
  const activeSources = safeSources.filter((s: LogSource) => s?.status === 'active').length;
  const totalEvents = safeSources.reduce((sum: number, s: LogSource) => sum + (s?.eventsReceived || 0), 0);

  return (
    <RoleGuard minimum="analyst" fallback="page">
    <div className="min-h-screen bg-gray-50 dark:bg-gray-900">
      <SIEMNavigation title="Log Sources" />
      
      <div className="container mx-auto py-6 px-4">
          <div className="flex items-center justify-between mb-6">
            <div>
              <h1 className="text-2xl font-semibold text-gray-900 dark:text-white" data-testid="page-title">
                Log Sources
              </h1>
              <p className="text-sm text-gray-500 dark:text-gray-400">
                Configure syslog, webhook, and API log ingestion sources
              </p>
            </div>
            <div className="flex gap-2">
              <Button variant="outline" onClick={() => queryClient.invalidateQueries({ queryKey: ['/api/siem/log-sources'] })}>
                <RefreshCw className="h-4 w-4 mr-2" />
                Refresh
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

          <div className="grid grid-cols-3 gap-4 mb-6">
            <Card>
              <CardContent className="pt-6">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm font-medium text-gray-500">Total Sources</p>
                    <p className="text-3xl font-bold text-blue-600">{sources.length}</p>
                  </div>
                  <Server className="h-8 w-8 text-blue-500" />
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="pt-6">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm font-medium text-gray-500">Active Sources</p>
                    <p className="text-3xl font-bold text-green-600">{activeSources}</p>
                  </div>
                  <CheckCircle className="h-8 w-8 text-green-500" />
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="pt-6">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm font-medium text-gray-500">Total Events</p>
                    <p className="text-3xl font-bold text-purple-600">{totalEvents.toLocaleString()}</p>
                  </div>
                  <Wifi className="h-8 w-8 text-purple-500" />
                </div>
              </CardContent>
            </Card>
          </div>

          <Tabs defaultValue="sources" className="space-y-4">
            <TabsList>
              <TabsTrigger value="sources">Log Sources ({sources.length})</TabsTrigger>
              <TabsTrigger value="custom-parsers">Custom Parsers</TabsTrigger>
            </TabsList>

            <TabsContent value="sources" className="space-y-4">

          <Card className="mb-6">
            <CardContent className="pt-6">
              <div className="relative">
                <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 h-4 w-4 text-gray-500 dark:text-gray-400" />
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
                  <Loader2 className="h-8 w-8 animate-spin text-gray-500 dark:text-gray-400" />
                </div>
              ) : sourcesError ? (
                <div className="text-center py-12 text-red-500">
                  <p>Failed to load log sources. Please refresh the page.</p>
                </div>
              ) : filteredSources.length === 0 ? (
                <div className="text-center py-12 text-gray-500">
                  <Server className="h-12 w-12 mx-auto mb-4 text-gray-500 dark:text-gray-400" />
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
                        className="border rounded-lg p-4 hover:bg-gray-50 dark:hover:bg-gray-800 transition-colors"
                        data-testid={`source-row-${source.id}`}
                      >
                        <div className="flex items-start justify-between">
                          <div className="flex items-start gap-4 flex-1">
                            <div className="p-2 bg-gray-100 dark:bg-gray-800 rounded-lg">
                              <ProtocolIcon className="h-6 w-6 text-gray-600 dark:text-gray-400" />
                            </div>
                            <div className="flex-1">
                              <div className="flex items-center gap-2 mb-1 flex-wrap">
                                <HealthDot source={source} />
                                <span className="font-medium text-gray-900 dark:text-white">{source.name}</span>
                                <Badge className={statusColors[source.status]}>{source.status}</Badge>
                                <Badge variant="secondary">{SOURCE_TYPE_LABELS[source.sourceType] ?? source.sourceType}</Badge>
                                {isSuperAdmin && source.tenantId && (
                                  <Badge variant="outline" className="text-xs font-mono">
                                    {(tenants as any[]).find((t: any) => t.id === source.tenantId)?.name ?? source.tenantId.slice(0, 8)}
                                  </Badge>
                                )}
                              </div>
                              {source.description && (
                                <p className="text-sm text-gray-600 dark:text-gray-400 mb-2">{source.description}</p>
                              )}
                              <div className="flex items-center gap-4 text-xs text-gray-500">
                                <span>Events: {(source.eventsReceived || 0).toLocaleString()}</span>
                                {source.eventsPerSecond != null && (
                                  <span className="text-blue-500 dark:text-blue-400 font-medium">{source.eventsPerSecond} EPS</span>
                                )}
                                {source.lastEventAt && !isNaN(new Date(source.lastEventAt).getTime()) && (
                                  <span>Last event: {new Date(source.lastEventAt).toLocaleString()}</span>
                                )}
                                {source.listenPort && (
                                  <span>Port: {source.listenPort}</span>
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
                                      ? `Last polled: ${new Date(source.lastPolledAt).toLocaleString()}`
                                      : "Not yet polled"}
                                  </span>
                                  {source.pollIntervalMinutes && (
                                    <span>· Every {source.pollIntervalMinutes}m</span>
                                  )}
                                </div>
                              )}
                              {source.sourceType === 'webhook' && (
                                <div className="flex items-center gap-2 mt-1">
                                  <code className="text-xs bg-gray-100 dark:bg-gray-700 px-2 py-0.5 rounded font-mono">
                                    POST {window.location.origin}/api/siem/log-sources/{source.id}/webhook
                                  </code>
                                  <button
                                    className="text-gray-500 dark:text-gray-400 hover:text-gray-700 dark:hover:text-gray-200"
                                    title="Copy webhook URL"
                                    onClick={() => {
                                      navigator.clipboard.writeText(`${window.location.origin}/api/siem/log-sources/${source.id}/webhook`);
                                      toast({ title: "Copied", description: "Webhook URL copied to clipboard" });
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
                              >
                                <Pause className="h-4 w-4" />
                              </Button>
                            ) : source.status === 'paused' ? (
                              <Button
                                size="sm"
                                variant="outline"
                                onClick={() => statusMutation.mutate({ id: source.id, status: 'active' })}
                                data-testid={`btn-resume-${source.id}`}
                              >
                                <Play className="h-4 w-4" />
                              </Button>
                            ) : null}
                            <Button
                              size="sm"
                              variant="outline"
                              className="text-cyan-600 hover:text-cyan-800 dark:text-cyan-400 dark:hover:text-cyan-200"
                              title="Send test event to verify ingestion pipeline"
                              onClick={() => testMutation.mutate(source.id)}
                              disabled={testMutation.isPending}
                              data-testid={`btn-test-${source.id}`}
                            >
                              {testMutation.isPending ? (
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
                                title="Poll Now — immediately fetch new events from this cloud API source"
                                onClick={() => pollNowMutation.mutate(source.id)}
                                disabled={pollNowMutation.isPending}
                                data-testid={`btn-poll-${source.id}`}
                              >
                                {pollNowMutation.isPending ? (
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
                                disabled={rotateTokenMutation.isPending}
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
                                  tenantId: source.tenantId || "",
                                  apiEndpoint: (source as any).apiEndpoint || "",
                                  pollIntervalMinutes: (source as any).pollIntervalMinutes || 5,
                                  pollCredentials: null, // never pre-fill credentials in UI
                                });
                              }}
                              data-testid={`btn-edit-${source.id}`}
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
                            >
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

            <TabsContent value="custom-parsers">
              <CustomParsersSection />
            </TabsContent>
          </Tabs>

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
              <div>
                <Label htmlFor="listenPort">Listen Port</Label>
                <Input
                  id="listenPort"
                  type="number"
                  value={formData.listenPort || 5514}
                  onChange={(e) => setFormData({
                    ...formData,
                    listenPort: parseInt(e.target.value) || 5514,
                  })}
                  data-testid="input-port"
                />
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
                                <div key={i} className="text-gray-400 truncate">• {e.message}</div>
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
                      <Input
                        id="pollInterval"
                        type="number"
                        min={1}
                        max={1440}
                        placeholder="5"
                        value={(formData as any).pollIntervalMinutes || 5}
                        onChange={(e) => setFormData({ ...formData, pollIntervalMinutes: parseInt(e.target.value) || 5 })}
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
                <Select
                  value={formData.tenantId}
                  onValueChange={(v) => setFormData({ ...formData, tenantId: v })}
                >
                  <SelectTrigger data-testid="select-tenant">
                    <SelectValue placeholder="Current tenant" />
                  </SelectTrigger>
                  <SelectContent>
                    {(tenants as any[]).map((t: any) => (
                      <SelectItem key={t.id} value={t.id}>{t.name}</SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <p className="text-xs text-gray-500 mt-1">Logs from this source are stored under the selected tenant.</p>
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
              <TabsTrigger value="instructions">Format Instructions</TabsTrigger>
            </TabsList>

            <TabsContent value="instructions" className="space-y-4">
              <Alert>
                <Info className="h-4 w-4" />
                <AlertTitle>CSV File Format</AlertTitle>
                <AlertDescription className="mt-2">
                  <div className="text-sm space-y-3">
                    <p className="font-medium">Your CSV file must have these columns (in order):</p>
                    <div className="bg-gray-100 dark:bg-gray-800 p-3 rounded-lg space-y-2 text-xs">
                      <div><span className="font-semibold text-blue-600">name</span> (required) - Unique name for the log source</div>
                      <div><span className="font-semibold text-gray-500">description</span> (optional) - Brief description</div>
                      <div><span className="font-semibold text-blue-600">sourceType</span> (required) - One of: <code className="bg-gray-200 dark:bg-gray-700 px-1 rounded">{VALID_SOURCE_TYPES.join(', ')}</code></div>
                      <div><span className="font-semibold text-gray-500">parserType</span> (optional) - One of: <code className="bg-gray-200 dark:bg-gray-700 px-1 rounded">{VALID_PARSER_TYPES.join(', ')}</code> (default: auto)</div>
                      <div><span className="font-semibold text-gray-500">listenPort</span> (optional) - TCP/UDP port for syslog receivers (default: 5514)</div>
                    </div>
                  </div>
                </AlertDescription>
              </Alert>

              <div className="space-y-2">
                <p className="text-sm font-medium">Example CSV Content:</p>
                <pre className="bg-gray-100 dark:bg-gray-800 p-3 rounded-lg text-xs overflow-x-auto">
{CSV_TEMPLATE}
                </pre>
              </div>

              <Button onClick={downloadTemplate} variant="outline" className="w-full">
                <Download className="h-4 w-4 mr-2" />
                Download Sample Template
              </Button>
            </TabsContent>

            <TabsContent value="upload" className="space-y-4">
              {parsedSources.length === 0 ? (
                <>
                  <div
                    {...getCsvRootProps()}
                    className={`border-2 border-dashed rounded-lg p-8 transition-colors cursor-pointer text-center ${
                      isCsvDragActive
                        ? 'border-blue-500 bg-blue-50 dark:bg-blue-900/20'
                        : 'border-gray-300 dark:border-gray-600 hover:border-blue-400'
                    }`}
                  >
                    <input {...getCsvInputProps()} data-testid="input-csv-upload" />
                    {isUploading ? (
                      <Loader2 className="h-10 w-10 mx-auto animate-spin text-blue-500" />
                    ) : (
                      <>
                        <FileText className="h-10 w-10 mx-auto text-gray-500 dark:text-gray-400 mb-3" />
                        <p className="text-lg font-medium text-gray-700 dark:text-gray-300">
                          {isCsvDragActive ? 'Drop your CSV file here' : 'Drag & drop your CSV file here'}
                        </p>
                        <p className="text-sm text-gray-500 mt-1">or click to browse</p>
                        <p className="text-xs text-gray-500 dark:text-gray-400 mt-3">Only .csv files are accepted</p>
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
                      <p className="text-sm text-gray-500">
                        {parsedSources.filter(s => s.isValid).length} valid, {parsedSources.filter(s => !s.isValid).length} with errors
                      </p>
                    </div>
                    <Button variant="outline" size="sm" onClick={() => setParsedSources([])}>
                      Upload Different File
                    </Button>
                  </div>

                  <div className="max-h-64 overflow-y-auto border rounded-lg">
                    <table className="w-full text-sm">
                      <thead className="bg-gray-50 dark:bg-gray-800 sticky top-0">
                        <tr>
                          <th className="px-3 py-2 text-left">Status</th>
                          <th className="px-3 py-2 text-left">Name</th>
                          <th className="px-3 py-2 text-left">Type</th>
                          <th className="px-3 py-2 text-left">Protocol</th>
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

            <div>
              <Label className="text-xs text-muted-foreground">Ingest endpoint</Label>
              <div className="flex items-center gap-2 mt-1">
                <code className="flex-1 text-xs bg-muted p-2 rounded break-all">
                  POST {window.location.origin}/api/siem/log-sources/{newSourceToken?.id}/ingest
                </code>
                <Button size="icon" variant="outline" className="shrink-0"
                  onClick={() => { navigator.clipboard.writeText(`${window.location.origin}/api/siem/log-sources/${newSourceToken?.id}/ingest`); toast({ title: "Copied", description: "Endpoint URL copied." }); }}>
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
                  onClick={() => { if (newSourceToken?.token) { navigator.clipboard.writeText(newSourceToken.token); toast({ title: "Copied", description: "API token copied to clipboard." }); } }}>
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
  hosts: ["${window.location.origin}"]
  path: "/api/siem/log-sources/${newSourceToken?.id}/ingest"
  headers:
    x-api-key: "${newSourceToken?.token}"`}</pre>
                </div>
              ) : newSourceToken?.sourceType === "kafka" ? (
                <div className="space-y-1">
                  <p className="text-xs text-muted-foreground">Configure Kafka Connect HTTP Sink:</p>
                  <pre className="text-xs bg-background p-2 rounded overflow-x-auto">{`connector.class=io.confluent.connect.http.HttpSinkConnector
http.api.url=${window.location.origin}/api/siem/log-sources/${newSourceToken?.id}/ingest
request.method=POST
headers=x-api-key:${newSourceToken?.token},Content-Type:application/json`}</pre>
                </div>
              ) : newSourceToken?.sourceType === "cloud_api" ? (
                <div className="space-y-1">
                  <p className="text-xs text-muted-foreground">Configure your cloud service to forward events to ExSIEM. Example using curl:</p>
                  <pre className="text-xs bg-background p-2 rounded overflow-x-auto">{`curl -X POST \\
  ${window.location.origin}/api/siem/log-sources/${newSourceToken?.id}/ingest \\
  -H "x-api-key: ${newSourceToken?.token}" \\
  -H "Content-Type: application/json" \\
  -d '[{"timestamp":"2024-01-01T00:00:00Z","level":"info","message":"...","source":"cloud"}]'`}</pre>
                  <p className="text-xs text-muted-foreground mt-2">For AWS: use EventBridge → Lambda → HTTP POST<br/>For Azure: use Event Hub → Azure Function → HTTP POST<br/>For GCP: use Pub/Sub → Cloud Function → HTTP POST</p>
                </div>
              ) : (
                <div className="space-y-1">
                  <p className="text-xs text-muted-foreground">Send JSON logs via HTTP POST:</p>
                  <pre className="text-xs bg-background p-2 rounded overflow-x-auto">{`curl -X POST \\
  ${window.location.origin}/api/siem/log-sources/${newSourceToken?.id}/ingest \\
  -H "x-api-key: ${newSourceToken?.token}" \\
  -H "Content-Type: application/json" \\
  -d '[{"timestamp":"2024-01-01T00:00:00Z","level":"warn","message":"Login failed","source":"app"}]'`}</pre>
                </div>
              )}
            </div>
          </div>
          <DialogFooter className="gap-2">
            <Button variant="outline" onClick={() => { navigator.clipboard.writeText(newSourceToken?.token ?? ""); toast({ title: "Copied" }); }}>
              <Copy className="h-4 w-4 mr-2" /> Copy Token
            </Button>
            <Button onClick={() => setNewSourceToken(null)}>Done</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      </div>
    </div>
    </RoleGuard>
  );
}

// ── Custom Parsers Section (QRadar DSM Editor equivalent) ────────────────────

function CustomParsersSection() {
  const [showCreate, setShowCreate] = useState(false);
  const [testLines, setTestLines] = useState("");
  const [testResult, setTestResult] = useState<any>(null);
  const [editParser, setEditParser] = useState<any>(null);
  const [formData, setFormData] = useState({
    name: "", description: "", priority: 100, detectRegex: "", detectContains: "",
    defaultSource: "", defaultCategory: "", defaultLevel: "info",
    fieldRules: '[\n  { "field": "sourceIp", "regex": "src=([\\\\d.]+)", "group": 1 },\n  { "field": "message", "regex": "msg=\\"([^\\"]+)\\"", "group": 1 }\n]',
  });

  const queryClient = useQueryClient();
  const { toast } = useToast();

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
      toast({ title: "Parser created and hot-loaded" });
      setShowCreate(false);
      resetForm();
    },
    onError: (e: any) => toast({ title: "Failed", description: e?.message || 'Operation failed', variant: "destructive" }),
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => apiJson(`/api/custom-parsers/${id}`, "DELETE"),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/custom-parsers"] });
      toast({ title: "Parser deleted" });
    },
    onError: (e: any) => toast({ title: "Failed", description: e?.message || "Failed to delete parser", variant: "destructive" }),
  });

  const testMutation = useMutation({
    mutationFn: (data: any) => apiJson("/api/custom-parsers/test", "POST", data),
    onSuccess: (data: any) => setTestResult(data),
    onError: (e: any) => toast({ title: "Test failed", description: e?.message || 'Operation failed', variant: "destructive" }),
  });

  const resetForm = () => {
    setFormData({ name: "", description: "", priority: 100, detectRegex: "", detectContains: "",
      defaultSource: "", defaultCategory: "", defaultLevel: "info",
      fieldRules: '[\n  { "field": "sourceIp", "regex": "src=([\\\\d.]+)", "group": 1 },\n  { "field": "message", "regex": "msg=\\"([^\\"]+)\\"", "group": 1 }\n]' });
    setEditParser(null);
    setTestResult(null);
    setTestLines("");
  };

  const handleSave = () => {
    try {
      const rules = JSON.parse(formData.fieldRules);
      createMutation.mutate({ ...formData, fieldRules: rules });
    } catch {
      toast({ title: "Invalid JSON in field rules", variant: "destructive" });
    }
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
              Create regex-based parsers for any log format. {stats?.loaded || 0} custom parsers loaded, {stats?.overrides || 0} built-in overrides.
            </CardDescription>
          </div>
          <Button size="sm" onClick={() => { resetForm(); setShowCreate(!showCreate); }}>
            <Plus className="h-4 w-4 mr-1" />
            {showCreate ? "Cancel" : "New Parser"}
          </Button>
        </div>
      </CardHeader>
      <CardContent>
        {showCreate && (
          <div className="border rounded-lg p-4 mb-4 space-y-3 bg-muted/30">
            <div className="grid grid-cols-2 gap-3">
              <div><label className="text-sm font-medium">Name</label><Input value={formData.name} onChange={e => setFormData(f => ({...f, name: e.target.value}))} placeholder="My Custom Parser" /></div>
              <div><label className="text-sm font-medium">Priority (lower = first)</label><Input type="number" value={formData.priority} onChange={e => setFormData(f => ({...f, priority: parseInt(e.target.value) || 100}))} /></div>
            </div>
            <div><label className="text-sm font-medium">Detection Regex (must match for parser to activate)</label><Input value={formData.detectRegex} onChange={e => setFormData(f => ({...f, detectRegex: e.target.value}))} placeholder="logid=\\d+.*devname=" className="font-mono text-sm" /></div>
            <div><label className="text-sm font-medium">Detection Contains (fast pre-check, optional)</label><Input value={formData.detectContains} onChange={e => setFormData(f => ({...f, detectContains: e.target.value}))} placeholder="logid=" className="font-mono text-sm" /></div>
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
            <div><label className="text-sm font-medium">Field Extraction Rules (JSON)</label><Textarea rows={6} value={formData.fieldRules} onChange={e => setFormData(f => ({...f, fieldRules: e.target.value}))} className="font-mono text-xs" /></div>
            <div><label className="text-sm font-medium">Sample Log Lines (for live test)</label><Textarea rows={3} value={testLines} onChange={e => setTestLines(e.target.value)} placeholder="Paste sample log lines here, one per line" className="font-mono text-xs" /></div>
            <div className="flex gap-2">
              <Button size="sm" variant="outline" onClick={handleTest} disabled={testMutation.isPending}>
                {testMutation.isPending ? <><Loader2 className="h-4 w-4 animate-spin mr-1" /> Testing...</> : "Test Parser"}
              </Button>
              <Button size="sm" onClick={handleSave} disabled={createMutation.isPending || !formData.name || !formData.detectRegex}>
                {createMutation.isPending ? <><Loader2 className="h-4 w-4 animate-spin mr-1" /> Saving...</> : "Save & Deploy"}
              </Button>
            </div>
            {testResult && (
              <div className="border rounded p-3 bg-background">
                <p className="text-sm font-medium mb-2">Test Results ({testResult.results?.length || 0} lines):</p>
                <pre className="text-xs font-mono overflow-x-auto max-h-40">{JSON.stringify(testResult.results, null, 2)}</pre>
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
                  {p.isEnabled === false && <Badge variant="secondary" className="ml-2 text-xs">Disabled</Badge>}
                  <p className="text-xs text-muted-foreground font-mono mt-1">detect: {p.detectRegex?.substring(0, 60)}</p>
                  {p.matchCount > 0 && <p className="text-xs text-green-600 mt-0.5">{p.matchCount} matches</p>}
                </div>
                <Button size="sm" variant="ghost" onClick={() => { if (confirm("Delete this parser?")) deleteMutation.mutate(p.id); }}>
                  <Trash2 className="h-4 w-4 text-red-500" />
                </Button>
              </div>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
