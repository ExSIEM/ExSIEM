import { useState, useCallback } from "react";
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
  Code
} from "lucide-react";
import SIEMNavigation from "@/components/SIEMNavigation";

interface LogSource {
  id: string;
  name: string;
  description?: string;
  sourceType: string;
  protocol: string;
  config: any;
  status: string;
  lastEventAt?: string;
  eventsReceived: number;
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

const protocolIcons: Record<string, any> = {
  syslog: Server,
  webhook: Globe,
  api: Wifi
};

const CSV_TEMPLATE = `name,description,sourceType,protocol,port,format
Main Firewall,Primary perimeter firewall,firewall,syslog,514,rfc5424
Web Server 1,Production web server,server,syslog,514,rfc3164
API Gateway,Cloud API gateway logs,cloud,webhook,,
Network Switch,Core network switch,network,syslog,1514,cef`;

const CSV_FORMAT_INSTRUCTIONS = `
Your CSV file should have these columns in order:

1. name (required) - A unique name for the log source
2. description (optional) - Brief description of the log source  
3. sourceType (required) - One of: firewall, server, network, endpoint, application, cloud
4. protocol (required) - One of: syslog, webhook, api
5. port (optional) - Port number for syslog (default: 514)
6. format (optional) - For syslog: rfc5424, rfc3164, cef, leef (default: rfc5424)
`;

interface ParsedLogSource {
  name: string;
  description: string;
  sourceType: string;
  protocol: string;
  config: { port?: number; format?: string };
  isValid: boolean;
  errors: string[];
}

export default function LogSources() {
  const [searchQuery, setSearchQuery] = useState("");
  const [isCreateOpen, setIsCreateOpen] = useState(false);
  const [isBulkUploadOpen, setIsBulkUploadOpen] = useState(false);
  const [selectedSource, setSelectedSource] = useState<LogSource | null>(null);
  const [parsedSources, setParsedSources] = useState<ParsedLogSource[]>([]);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [isUploading, setIsUploading] = useState(false);
  const [formData, setFormData] = useState({
    name: "",
    description: "",
    sourceType: "firewall",
    protocol: "syslog",
    config: {
      port: 514,
      format: "rfc5424"
    }
  });
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const { data: sources = [], isLoading } = useQuery<LogSource[]>({
    queryKey: ['/api/siem/log-sources'],
  });

  const createMutation = useMutation({
    mutationFn: async (data: any) => {
      return apiJson('/api/siem/log-sources', 'POST', data);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['/api/siem/log-sources'] });
      toast({ title: "Source created", description: "Log source has been created." });
      setIsCreateOpen(false);
      resetForm();
    },
    onError: () => {
      toast({ title: "Error", description: "Failed to create log source.", variant: "destructive" });
    }
  });

  const updateMutation = useMutation({
    mutationFn: async ({ id, data }: { id: string; data: any }) => {
      return apiJson(`/api/siem/log-sources/${id}`, 'PUT', data);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['/api/siem/log-sources'] });
      toast({ title: "Source updated", description: "Log source has been updated." });
      setSelectedSource(null);
    },
    onError: () => {
      toast({ title: "Error", description: "Failed to update log source.", variant: "destructive" });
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
    onError: () => {
      toast({ title: "Error", description: "Failed to delete log source.", variant: "destructive" });
    }
  });

  const statusMutation = useMutation({
    mutationFn: async ({ id, status }: { id: string; status: string }) => {
      return apiJson(`/api/siem/log-sources/${id}`, 'PUT', { status });
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['/api/siem/log-sources'] });
    }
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
    onError: () => {
      toast({ title: "Error", description: "Failed to import log sources.", variant: "destructive" });
    }
  });

  const parseCSV = (content: string): ParsedLogSource[] => {
    const lines = content.trim().split('\n');
    if (lines.length < 2) return [];
    
    const validSourceTypes = ['firewall', 'server', 'network', 'endpoint', 'application', 'cloud'];
    const validProtocols = ['syslog', 'webhook', 'api'];
    const validFormats = ['rfc5424', 'rfc3164', 'cef', 'leef'];
    
    return lines.slice(1).map((line, index) => {
      const values = line.split(',').map(v => v.trim());
      const [name, description, sourceType, protocol, port, format] = values;
      const errors: string[] = [];
      
      if (!name) errors.push('Name is required');
      if (!sourceType || !validSourceTypes.includes(sourceType.toLowerCase())) {
        errors.push(`Invalid source type. Must be one of: ${validSourceTypes.join(', ')}`);
      }
      if (!protocol || !validProtocols.includes(protocol.toLowerCase())) {
        errors.push(`Invalid protocol. Must be one of: ${validProtocols.join(', ')}`);
      }
      if (format && !validFormats.includes(format.toLowerCase())) {
        errors.push(`Invalid format. Must be one of: ${validFormats.join(', ')}`);
      }
      
      return {
        name: name || `Row ${index + 2}`,
        description: description || '',
        sourceType: sourceType?.toLowerCase() || 'server',
        protocol: protocol?.toLowerCase() || 'syslog',
        config: {
          port: port ? parseInt(port) || 514 : 514,
          format: format?.toLowerCase() || 'rfc5424'
        },
        isValid: errors.length === 0,
        errors
      };
    }).filter(s => s.name && s.name !== `Row ${lines.indexOf(s.name)}`);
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
      protocol: s.protocol,
      config: s.config
    })));
  };

  const resetForm = () => {
    setFormData({
      name: "",
      description: "",
      sourceType: "firewall",
      protocol: "syslog",
      config: { port: 514, format: "rfc5424" }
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
                <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 h-4 w-4 text-gray-400" />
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
                  <Loader2 className="h-8 w-8 animate-spin text-gray-400" />
                </div>
              ) : filteredSources.length === 0 ? (
                <div className="text-center py-12 text-gray-500">
                  <Server className="h-12 w-12 mx-auto mb-4 text-gray-400" />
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
                    const ProtocolIcon = protocolIcons[source.protocol] || Server;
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
                              <div className="flex items-center gap-2 mb-1">
                                <span className="font-medium text-gray-900 dark:text-white">{source.name}</span>
                                <Badge className={statusColors[source.status]}>{source.status}</Badge>
                                <Badge variant="outline">{source.protocol}</Badge>
                                <Badge variant="secondary">{source.sourceType}</Badge>
                              </div>
                              {source.description && (
                                <p className="text-sm text-gray-600 dark:text-gray-400 mb-2">{source.description}</p>
                              )}
                              <div className="flex items-center gap-4 text-xs text-gray-500">
                                <span>Events: {(source.eventsReceived || 0).toLocaleString()}</span>
                                {source.lastEventAt && (
                                  <span>Last event: {new Date(source.lastEventAt).toLocaleString()}</span>
                                )}
                                {source.errorCount > 0 && (
                                  <span className="text-red-500">Errors: {source.errorCount}</span>
                                )}
                              </div>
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
                              variant="ghost"
                              onClick={() => {
                                setSelectedSource(source);
                                setFormData({
                                  name: source.name,
                                  description: source.description || "",
                                  sourceType: source.sourceType,
                                  protocol: source.protocol,
                                  config: source.config || {}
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
                <Label htmlFor="sourceType">Source Type</Label>
                <Select value={formData.sourceType} onValueChange={(v) => setFormData({ ...formData, sourceType: v })}>
                  <SelectTrigger data-testid="select-source-type">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="firewall">Firewall</SelectItem>
                    <SelectItem value="server">Server</SelectItem>
                    <SelectItem value="network">Network Device</SelectItem>
                    <SelectItem value="endpoint">Endpoint</SelectItem>
                    <SelectItem value="application">Application</SelectItem>
                    <SelectItem value="cloud">Cloud Service</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div>
                <Label htmlFor="protocol">Protocol</Label>
                <Select value={formData.protocol} onValueChange={(v) => setFormData({ ...formData, protocol: v })}>
                  <SelectTrigger data-testid="select-protocol">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="syslog">Syslog</SelectItem>
                    <SelectItem value="webhook">Webhook</SelectItem>
                    <SelectItem value="api">API</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>
            {formData.protocol === 'syslog' && (
              <div className="grid grid-cols-2 gap-4">
                <div>
                  <Label htmlFor="port">Port</Label>
                  <Input
                    id="port"
                    type="number"
                    value={formData.config.port || 514}
                    onChange={(e) => setFormData({ 
                      ...formData, 
                      config: { ...formData.config, port: parseInt(e.target.value) || 514 }
                    })}
                    data-testid="input-port"
                  />
                </div>
                <div>
                  <Label htmlFor="format">Format</Label>
                  <Select value={formData.config.format || 'rfc5424'} onValueChange={(v) => setFormData({ ...formData, config: { ...formData.config, format: v } })}>
                    <SelectTrigger data-testid="select-format">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="rfc5424">RFC 5424</SelectItem>
                      <SelectItem value="rfc3164">RFC 3164</SelectItem>
                      <SelectItem value="cef">CEF</SelectItem>
                      <SelectItem value="leef">LEEF</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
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
                      <div><span className="font-semibold text-blue-600">sourceType</span> (required) - One of: <code className="bg-gray-200 dark:bg-gray-700 px-1 rounded">firewall, server, network, endpoint, application, cloud</code></div>
                      <div><span className="font-semibold text-blue-600">protocol</span> (required) - One of: <code className="bg-gray-200 dark:bg-gray-700 px-1 rounded">syslog, webhook, api</code></div>
                      <div><span className="font-semibold text-gray-500">port</span> (optional) - Port number for syslog, default is 514</div>
                      <div><span className="font-semibold text-gray-500">format</span> (optional) - For syslog: <code className="bg-gray-200 dark:bg-gray-700 px-1 rounded">rfc5424, rfc3164, cef, leef</code></div>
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
                        <FileText className="h-10 w-10 mx-auto text-gray-400 mb-3" />
                        <p className="text-lg font-medium text-gray-700 dark:text-gray-300">
                          {isCsvDragActive ? 'Drop your CSV file here' : 'Drag & drop your CSV file here'}
                        </p>
                        <p className="text-sm text-gray-500 mt-1">or click to browse</p>
                        <p className="text-xs text-gray-400 mt-3">Only .csv files are accepted</p>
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
                          <tr key={idx} className={source.isValid ? '' : 'bg-red-50 dark:bg-red-900/20'}>
                            <td className="px-3 py-2">
                              {source.isValid ? (
                                <CheckCircle className="h-4 w-4 text-green-500" />
                              ) : (
                                <XCircle className="h-4 w-4 text-red-500" />
                              )}
                            </td>
                            <td className="px-3 py-2 font-medium">{source.name}</td>
                            <td className="px-3 py-2">{source.sourceType}</td>
                            <td className="px-3 py-2">{source.protocol}</td>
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
      </div>
    </div>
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
    onError: (e: any) => toast({ title: "Failed", description: e.message, variant: "destructive" }),
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => apiJson(`/api/custom-parsers/${id}`, "DELETE"),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/custom-parsers"] });
      toast({ title: "Parser deleted" });
    },
  });

  const testMutation = useMutation({
    mutationFn: (data: any) => apiJson("/api/custom-parsers/test", "POST", data),
    onSuccess: (data: any) => setTestResult(data),
    onError: (e: any) => toast({ title: "Test failed", description: e.message, variant: "destructive" }),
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
