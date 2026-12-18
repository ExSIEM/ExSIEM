import { useState, useEffect } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useQuery, useMutation } from "@tanstack/react-query";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useToast } from "@/hooks/use-toast";
import { apiRequest } from "@/lib/queryClient";
import { localInputToIso } from "@/lib/dates";
import { 
  Search, 
  Download, 
  Filter, 
  RefreshCw, 
  Clock, 
  AlertTriangle, 
  Database, 
  Shield, 
  Activity, 
  Bug, 
  FileText,
  Calendar,
  User,
  Globe,
  Play,
  Square,
  Settings,
  BarChart3,
  Eye,
  ChevronRight,
  ChevronDown,
  ExternalLink
} from "lucide-react";
import SIEMNavigation from "@/components/SIEMNavigation";
import { formatDateTime, formatNumber } from "@/lib/clock";
import { LOG_TYPES, type LogTypeValue } from "@shared/logTypes";

// Enhanced log entry interface for comprehensive log management
interface LogEntry {
  id: string;
  timestamp: string;
  level: 'error' | 'warn' | 'info' | 'http' | 'debug';
  message: string;
  service?: string;
  component?: string;
  operation?: string;
  duration?: number;
  userId?: string;
  tenantId?: string;
  ip?: string;
  userAgent?: string;
  method?: string;
  path?: string;
  statusCode?: number;
  requestId?: string;
  correlationId?: string;
  category?: string;
  severity?: string;
  metadata?: any;
  stack?: string;
  errorType?: string;
  source?: string;
}

interface LogQuery {
  logType: LogTypeValue;
  level?: string;
  timeRange: string;
  search?: string;
  component?: string;
  userId?: string;
  tenantId?: string;
  startDate?: string;
  endDate?: string;
  limit: number;
  offset: number;
}

interface LogAnalytics {
  archive?: { objects: number; logsAtMost: number; from: string | null; to: string | null } | null;
  totalLogs: number;
  logsByLevel: Record<string, number>;
  logsByComponent: Record<string, number>;
  logsByHour: Array<{ hour: string; count: number }>;
  topErrors: Array<{ message: string; count: number }>;
  slowestOperations: Array<{ operation: string; avgDuration: number }>;
  topUsers: Array<{ userId: string; count: number }>;
  errorRate: number;
  /** null when response time is not tracked at all — distinct from "measured 0". */
  averageResponseTime: number | null;
  /** Field names the server did NOT compute, so an empty array isn't read as "none found". */
  notComputed?: string[];
}

const LOG_LEVELS = [
  { value: 'all', label: 'All Levels', color: 'bg-gray-100' },
  { value: 'error', label: 'Error', color: 'bg-red-100 text-red-800' },
  { value: 'warn', label: 'Warning', color: 'bg-yellow-100 text-yellow-800' },
  { value: 'info', label: 'Info', color: 'bg-blue-100 text-blue-800' },
  { value: 'http', label: 'HTTP', color: 'bg-purple-100 text-purple-800' },
  { value: 'debug', label: 'Debug', color: 'bg-muted text-muted-foreground' }
];

const TIME_RANGES = [
  { value: '1h', label: 'Last Hour' },
  { value: '6h', label: 'Last 6 Hours' },
  { value: '24h', label: 'Last 24 Hours' },
  { value: '7d', label: 'Last 7 Days' },
  { value: '30d', label: 'Last 30 Days' },
  { value: 'custom', label: 'Custom Range' }
];

// The tabs along the top come from shared/logTypes.ts — the same list the
// server turns into a filter — so a tab cannot exist that narrows nothing. They
// used to be a list of their own here, sent as `logType=` to routes that never
// applied it: every tab listed every log. Only the icons are the page's.
const LOG_TYPE_ICONS: Record<LogTypeValue, typeof FileText> = {
  all: FileText,
  application: Activity,
  audit: Shield,
  security: AlertTriangle,
  performance: BarChart3,
  error: Bug,
};

export default function LogManagementPage() {
  const [query, setQuery] = useState<LogQuery>({
    logType: 'all',
    level: 'all',
    timeRange: '24h',
    search: '',
    limit: 50,
    offset: 0
  });
  const [debouncedQuery, setDebouncedQuery] = useState(query);
  const [selectedLog, setSelectedLog] = useState<LogEntry | null>(null);
  const [isDetailOpen, setIsDetailOpen] = useState(false);
  const [isStreamingActive, setIsStreamingActive] = useState(false);
  const [expandedRows, setExpandedRows] = useState<Set<string>>(new Set());
  // What the cold tier contributed to this page (server/logManagementCold.ts):
  // logs past the warm window live in the archive, not the database.
  const [coldNote, setColdNote] = useState<{ searched: boolean; rows: number; filesScanned: number; ms: number; more: boolean; partial: string | null } | null>(null);
  const [customDateRange, setCustomDateRange] = useState({
    start: '',
    end: ''
  });
  const { toast } = useToast();

  // Debounce text-field changes (search/component/userId) by 350ms
  useEffect(() => {
    const t = setTimeout(() => setDebouncedQuery(query), 350);
    return () => clearTimeout(t);
  }, [query]);

  // Fetch logs based on current query
  const { data: logs = [], isLoading, isError: logsError, refetch } = useQuery<LogEntry[]>({
    queryKey: ['/api/logs/management', debouncedQuery],
    queryFn: async () => {
      const params = new URLSearchParams();
      Object.entries(debouncedQuery).forEach(([key, value]) => {
        // The server paginates by a 1-based `page`, not a row `offset`. Sending
        // `offset` was silently ignored (server fell back to page=1), so "Next"
        // refetched and returned the SAME first page while the footer relabeled
        // it "51–100" — pages repeated and later pages were unreachable.
        if (key === 'offset') return;
        if (value && value !== 'all') {
          params.append(key, value.toString());
        }
      });
      const pageNum = Math.floor((debouncedQuery.offset || 0) / (debouncedQuery.limit || 50)) + 1;
      params.set('page', String(pageNum));

      const response = await apiRequest(`/api/logs/management?${params}`, 'GET');
      const data = await response.json();
      setColdNote(Array.isArray(data) ? null : (data.cold ?? null));
      return Array.isArray(data) ? data : (data.logs ?? []);
    },
    refetchInterval: isStreamingActive ? 5000 : false
  });

  // Fetch log analytics
  const { data: analytics } = useQuery<LogAnalytics>({
    queryKey: ['/api/logs/analytics', query.logType, query.timeRange],
    queryFn: async () => {
      const params = new URLSearchParams({
        logType: query.logType,
        timeRange: query.timeRange
      });
      
      const response = await apiRequest(`/api/logs/analytics?${params}`, 'GET');
      return response.json();
    }
  });

  // Export logs mutation
  // The export covers the FILTERED SET, not the page on screen: `query` carries
  // the table's limit (50) and offset, and copying every field of it into the
  // export URL made the "export" one page of rows, announced as a success. The
  // filters go, the paging does not, and the route's ceiling (10,000) is asked
  // for explicitly; the route answers X-Export-Row-Count / X-Export-Total /
  // X-Export-Truncated, which the toast now reads instead of assuming.
  const exportMutation = useMutation({
    mutationFn: async (format: 'csv' | 'json') => {
      const params = new URLSearchParams();
      Object.entries(query).forEach(([key, value]) => {
        if (key === 'limit' || key === 'offset') return;
        if (value && value !== 'all') {
          params.append(key, value.toString());
        }
      });
      params.append('limit', '10000');
      params.append('format', format);
      
      const response = await apiRequest(`/api/logs/export?${params}`, 'GET');
      const blob = await response.blob();
      const rowCount = parseInt(response.headers.get('X-Export-Row-Count') || '0', 10);
      const total = parseInt(response.headers.get('X-Export-Total') || '0', 10);
      const truncated = response.headers.get('X-Export-Truncated') === 'true';
      // Rows that came from cold storage, and whether that read was complete.
      const archiveRows = parseInt(response.headers.get('X-Export-Archive-Rows') || '0', 10);
      const archiveIncomplete = response.headers.get('X-Export-Archive-Incomplete');
      
      // Create download
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `logs-${Date.now()}.${format}`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      window.URL.revokeObjectURL(url);
      
      return { rowCount, total, truncated, archiveRows, archiveIncomplete };
    },
    onSuccess: ({ rowCount, total, truncated, archiveRows, archiveIncomplete }) => {
      const fromArchive = archiveRows > 0 ? ` ${formatNumber(archiveRows)} of them came from the archive.` : "";
      if (archiveIncomplete) {
        toast({ title: `Exported ${formatNumber(rowCount)} rows — the archive could not be read completely`, description: `${archiveIncomplete}.${fromArchive}`, variant: "destructive" });
        return;
      }
      // With archive rows the server knows only that more exist, not how many.
      if (truncated && total <= rowCount + 1) {
        toast({ title: `Exported ${formatNumber(rowCount)} rows; more match`, description: `The export stops at the server's ceiling and older logs in the archive were left out. Narrow the time range or add a filter.${fromArchive}` });
        return;
      }
      toast(truncated
        ? { title: `Exported ${formatNumber(rowCount)} of ${formatNumber(total)} matching rows`, description: "The export stops at the server's ceiling. Narrow the time range or filters to export the rest.", variant: "destructive" }
        : { title: "Export Successful", description: `${formatNumber(rowCount)} matching row${rowCount === 1 ? "" : "s"} downloaded.${fromArchive}` });
    },
    onError: (error: any) => {
      toast({
        title: "Export Failed",
        description: error?.message || 'Operation failed',
        variant: "destructive",
      });
    }
  });

  const handleSearch = () => {
    if (query.timeRange === 'custom' && (!customDateRange.start || !customDateRange.end)) {
      toast({
        title: "Custom Date Range Required",
        description: "Please select start and end dates for custom range",
        variant: "destructive",
      });
      return;
    }
    
    setQuery(prev => ({
      ...prev,
      startDate: query.timeRange === 'custom' ? localInputToIso(customDateRange.start) : undefined,
      endDate: query.timeRange === 'custom' ? localInputToIso(customDateRange.end) : undefined,
      offset: 0
    }));
  };

  const toggleRowExpansion = (logId: string) => {
    setExpandedRows(prev => {
      const newSet = new Set(prev);
      if (newSet.has(logId)) {
        newSet.delete(logId);
      } else {
        newSet.add(logId);
      }
      return newSet;
    });
  };

  const getLogLevelColor = (level: string) => {
    const levelConfig = LOG_LEVELS.find(l => l.value === level);
    return levelConfig?.color || 'bg-gray-100';
  };

  const formatTimestamp = (timestamp: string) => formatDateTime(timestamp);

  const formatDuration = (duration?: number) => {
    if (!duration) return '-';
    if (duration < 1000) return `${duration.toFixed(1)}ms`;
    return `${(duration / 1000).toFixed(2)}s`;
  };

  const truncateMessage = (message: string, maxLength: number = 100) => {
    return message.length > maxLength ? message.substring(0, maxLength) + '...' : message;
  };

  return (
    <RoleGuard minimum="admin" fallback="page">
    <div>
      <SIEMNavigation 
        title="Log Management" 
        icon={FileText}
        showBack={true}
        showRefresh={true}
      >
        <div className="flex items-center space-x-2">
          <Button
            variant={isStreamingActive ? "destructive" : "outline"}
            size="sm"
            onClick={() => setIsStreamingActive(!isStreamingActive)}
            data-testid="button-toggle-streaming"
          >
            {isStreamingActive ? <Square className="h-4 w-4 mr-1" /> : <Play className="h-4 w-4 mr-1" />}
            {isStreamingActive ? 'Stop' : 'Stream'} Logs
          </Button>
        </div>
      </SIEMNavigation>

      <div className="container mx-auto px-4 py-6">
        {/* A new tab is a new question: back to the first page of its answer,
            not page N of the previous tab's (which may not exist). */}
        <Tabs value={query.logType} onValueChange={(value) => setQuery(prev => ({ ...prev, logType: value as LogTypeValue, offset: 0 }))}>
          {/* Wraps instead of running off the right edge: on a phone the last
              three tabs used to sit outside the screen. */}
          <TabsList className="mb-6 h-auto flex-wrap justify-start">
            {LOG_TYPES.map((type) => {
              const Icon = LOG_TYPE_ICONS[type.value];
              return (
                <TabsTrigger
                  key={type.value}
                  value={type.value}
                  className="flex items-center space-x-2"
                  title={type.selects}
                  data-testid={`tab-log-type-${type.value}`}
                >
                  <Icon className="h-4 w-4" />
                  <span>{type.label}</span>
                </TabsTrigger>
              );
            })}
          </TabsList>

          {/* The cards below count the database. Older logs are in the archive: say how many, not nothing. */}
          {analytics?.archive && analytics.archive.objects > 0 && (
            <div className="mb-3 rounded-md border px-3 py-2 text-sm text-muted-foreground" data-testid="analytics-archive-note">
              These figures count the logs still in the database. Up to {formatNumber(analytics.archive.logsAtMost)} older logs in this time range
              {analytics.archive.from && analytics.archive.to ? ` (${formatDateTime(analytics.archive.from)} to ${formatDateTime(analytics.archive.to)})` : ""} are
              in the archive and are not counted here; searching and exporting still return them.
            </div>
          )}
          {/* Analytics Overview */}
          {analytics && (
            <div className="grid grid-cols-1 md:grid-cols-4 gap-4 mb-6">
              <Card>
                <CardHeader className="pb-2">
                  <CardTitle className="text-sm font-medium">Total Logs</CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="text-2xl font-bold">{formatNumber((analytics.totalLogs ?? 0))}</div>
                </CardContent>
              </Card>
              
              <Card>
                <CardHeader className="pb-2">
                  <CardTitle className="text-sm font-medium">Error Rate</CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="text-2xl font-bold text-red-600">
                    {((analytics.errorRate ?? 0) * 100).toFixed(2)}%
                  </div>
                </CardContent>
              </Card>
              
              <Card>
                <CardHeader className="pb-2">
                  <CardTitle className="text-sm font-medium">Avg Response Time</CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="text-2xl font-bold">
                    {analytics.notComputed?.includes("averageResponseTime")
                      ? "—"
                      : formatDuration(analytics.averageResponseTime ?? undefined)}
                  </div>
                  {analytics.notComputed?.includes("averageResponseTime") && (
                    // The server reports this as not computed rather than 0.
                    // Without this note a bare "—" reads as "no traffic" instead
                    // of "request durations are not recorded".
                    <p className="text-xs text-muted-foreground mt-1">Not tracked in this build</p>
                  )}
                </CardContent>
              </Card>
              
              <Card>
                <CardHeader className="pb-2">
                  <CardTitle className="text-sm font-medium">Active Components</CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="text-2xl font-bold">
                    {Object.keys(analytics.logsByComponent ?? {}).length}
                  </div>
                </CardContent>
              </Card>
            </div>
          )}

          {/* Filters */}
          <Card className="mb-6">
            <CardHeader>
              <CardTitle className="flex items-center space-x-2">
                <Filter className="h-5 w-5" />
                <span>Filters</span>
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-1 md:grid-cols-6 gap-4 mb-4">
                <div>
                  <label className="block text-sm font-medium mb-1">Log Level</label>
                  <Select value={query.level} onValueChange={(value) => setQuery(prev => ({ ...prev, level: value, offset: 0 }))}>
                    <SelectTrigger data-testid="select-log-level">
                      <SelectValue placeholder="Select level" />
                    </SelectTrigger>
                    <SelectContent>
                      {LOG_LEVELS.map((level) => (
                        <SelectItem key={level.value} value={level.value}>
                          <div className="flex items-center space-x-2">
                            <div className={`w-2 h-2 rounded-full ${level.color}`}></div>
                            <span>{level.label}</span>
                          </div>
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>

                <div>
                  <label className="block text-sm font-medium mb-1">Time Range</label>
                  <Select value={query.timeRange} onValueChange={(value) => {
                    setQuery(prev => ({ ...prev, timeRange: value, offset: 0 }));
                    if (value !== 'custom') setCustomDateRange({ start: '', end: '' });
                  }}>
                    <SelectTrigger data-testid="select-time-range">
                      <SelectValue placeholder="Select range" />
                    </SelectTrigger>
                    <SelectContent>
                      {TIME_RANGES.map((range) => (
                        <SelectItem key={range.value} value={range.value}>
                          {range.label}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>

                <div>
                  <label className="block text-sm font-medium mb-1">Component</label>
                  <Input
                    placeholder="Filter by component"
                    value={query.component || ''}
                    onChange={(e) => setQuery(prev => ({ ...prev, component: e.target.value }))}
                    data-testid="input-component-filter"
                  />
                </div>

                <div>
                  <label className="block text-sm font-medium mb-1">User ID</label>
                  <Input
                    placeholder="Filter by user"
                    value={query.userId || ''}
                    onChange={(e) => setQuery(prev => ({ ...prev, userId: e.target.value }))}
                    data-testid="input-user-filter"
                  />
                </div>

                <div>
                  <label className="block text-sm font-medium mb-1">Search Text</label>
                  <Input
                    placeholder="Search in messages"
                    value={query.search || ''}
                    onChange={(e) => setQuery(prev => ({ ...prev, search: e.target.value }))}
                    data-testid="input-search-filter"
                  />
                </div>

                <div>
                  <label className="block text-sm font-medium mb-1">Limit</label>
                  <Select value={query.limit.toString()} onValueChange={(value) => setQuery(prev => ({ ...prev, limit: parseInt(value), offset: 0 }))}>
                    <SelectTrigger data-testid="select-limit">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="25">25</SelectItem>
                      <SelectItem value="50">50</SelectItem>
                      <SelectItem value="100">100</SelectItem>
                      <SelectItem value="200">200</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              </div>

              {query.timeRange === 'custom' && (
                <div className="grid grid-cols-2 gap-4 mb-4">
                  <div>
                    <label className="block text-sm font-medium mb-1">Start Date</label>
                    <Input
                      type="datetime-local"
                      value={customDateRange.start}
                      onChange={(e) => setCustomDateRange(prev => ({ ...prev, start: e.target.value }))}
                      data-testid="input-start-date"
                    />
                  </div>
                  <div>
                    <label className="block text-sm font-medium mb-1">End Date</label>
                    <Input
                      type="datetime-local"
                      value={customDateRange.end}
                      onChange={(e) => setCustomDateRange(prev => ({ ...prev, end: e.target.value }))}
                      data-testid="input-end-date"
                    />
                  </div>
                </div>
              )}

              <div className="flex items-center space-x-2">
                <Button onClick={handleSearch} data-testid="button-search-logs">
                  <Search className="h-4 w-4 mr-2" />
                  Search Logs
                </Button>
                <Button variant="outline" onClick={() => refetch()} data-testid="button-refresh-logs">
                  <RefreshCw className="h-4 w-4 mr-2" />
                  Refresh
                </Button>
                <Button 
                  variant="outline" 
                  onClick={() => exportMutation.mutate('csv')}
                  disabled={exportMutation.isPending}
                  data-testid="button-export-csv"
                >
                  <Download className="h-4 w-4 mr-2" />
                  Export CSV
                </Button>
                <Button 
                  variant="outline" 
                  onClick={() => exportMutation.mutate('json')}
                  disabled={exportMutation.isPending}
                  data-testid="button-export-json"
                >
                  <Download className="h-4 w-4 mr-2" />
                  Export JSON
                </Button>
              </div>
            </CardContent>
          </Card>

          {/* Log Results */}
          <TabsContent value={query.logType}>
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center justify-between">
                  <span>Log Entries</span>
                  <div className="flex items-center space-x-2 text-sm text-gray-500 dark:text-gray-400">
                    {isStreamingActive && (
                      <Badge variant="default" className="animate-pulse">
                        <Activity className="h-3 w-3 mr-1" />
                        Live
                      </Badge>
                    )}
                    <span>{logs.length} entries</span>
                  </div>
                </CardTitle>
                <CardDescription>
                  Viewing {query.logType === 'all' ? 'all types of' : query.logType} logs from the last {query.timeRange}
                </CardDescription>
              </CardHeader>
              <CardContent>
                {!isLoading && !logsError && coldNote && (coldNote.rows > 0 || coldNote.partial) && (
                  <div className="mb-3 rounded-md border px-3 py-2 text-sm" data-testid="logs-cold-note">
                    {coldNote.rows > 0 && (
                      <span data-testid="logs-cold-rows">
                        {coldNote.rows} of these {coldNote.rows === 1 ? "is" : "are"} from the archive (older logs kept in cold storage)
                        {coldNote.searched ? ` — ${coldNote.filesScanned} archive file${coldNote.filesScanned === 1 ? "" : "s"} read in ${(coldNote.ms / 1000).toFixed(1)} s` : ""}.
                        {coldNote.more ? " There are more further back: use Next, or narrow the search." : ""}
                      </span>
                    )}
                    {coldNote.partial && (
                      <span className="block text-amber-600 dark:text-amber-400" data-testid="logs-cold-partial">Incomplete: {coldNote.partial}.</span>
                    )}
                  </div>
                )}
                {isLoading ? (
                  <div className="text-center py-8">Loading logs...</div>
                ) : logsError ? (
                  <div className="text-center py-8 text-red-500">
                    Failed to load logs. Please try refreshing.
                  </div>
                ) : logs.length === 0 ? (
                  <div className="text-center py-8 text-gray-500 dark:text-gray-400">
                    No logs found matching your criteria
                  </div>
                ) : (
                  <div className="space-y-1">
                    {logs.map((log) => (
                      <div key={log.id} className="border rounded-lg">
                        <div 
                          className="flex items-center justify-between p-4 hover:bg-muted/50 cursor-pointer"
                          onClick={() => toggleRowExpansion(log.id)}
                          data-testid={`log-entry-${log.id}`}
                        >
                          <div className="flex items-center space-x-4 flex-1 min-w-0">
                            <Button
                              variant="ghost"
                              size="sm"
                              className="p-0 h-6 w-6"
                              aria-expanded={expandedRows.has(log.id)}
                              aria-label={expandedRows.has(log.id) ? "Collapse log row" : "Expand log row"}
                              title={expandedRows.has(log.id) ? "Collapse" : "Expand"}
                            >
                              {expandedRows.has(log.id) ? (
                                <ChevronDown className="h-4 w-4" />
                              ) : (
                                <ChevronRight className="h-4 w-4" />
                              )}
                            </Button>
                            
                            <Badge className={getLogLevelColor(log.level)}>
                              {(log.level || 'info').toUpperCase()}
                            </Badge>
                            {(log as any).storageTier === "cold" && (
                              <Badge variant="outline" title="Read from cold storage" data-testid={`log-archive-${log.id}`}>Archive</Badge>
                            )}

                            <span className="text-sm text-gray-500 dark:text-gray-400 font-mono whitespace-nowrap">
                              {formatTimestamp(log.timestamp)}
                            </span>
                            
                            {log.component && (
                              <Badge variant="outline" className="text-xs">
                                {log.component}
                              </Badge>
                            )}
                            
                            <div className="flex-1 min-w-0">
                              <p className="text-sm font-medium truncate">
                                {truncateMessage(log.message)}
                              </p>
                              {log.operation && (
                                <p className="text-xs text-gray-500 dark:text-gray-400">
                                  {log.operation} {log.duration && `(${formatDuration(log.duration)})`}
                                </p>
                              )}
                            </div>
                          </div>
                          
                          <div className="flex items-center space-x-2">
                            {log.correlationId && (
                              <Badge variant="secondary" className="text-xs">
                                ID: {log.correlationId.slice(-8)}
                              </Badge>
                            )}
                            
                            <Button
                              variant="ghost"
                              size="sm"
                              onClick={(e) => {
                                e.stopPropagation();
                                setSelectedLog(log);
                                setIsDetailOpen(true);
                              }}
                              data-testid={`button-view-details-${log.id}`}
                              aria-label="View log details"
                              title="View log details"
                            >
                              <Eye className="h-4 w-4" />
                            </Button>
                          </div>
                        </div>
                        
                        {expandedRows.has(log.id) && (
                          <div className="border-t bg-muted p-4">
                            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-sm">
                              <div>
                                <h4 className="font-semibold mb-2">Log Details</h4>
                                <dl className="space-y-1">
                                  <div className="flex justify-between">
                                    <dt className="text-gray-500 dark:text-gray-400">Service:</dt>
                                    <dd className="font-mono">{log.service || '-'}</dd>
                                  </div>
                                  <div className="flex justify-between">
                                    <dt className="text-gray-500 dark:text-gray-400">Request ID:</dt>
                                    <dd className="font-mono">{log.requestId || '-'}</dd>
                                  </div>
                                  <div className="flex justify-between">
                                    <dt className="text-gray-500 dark:text-gray-400">User ID:</dt>
                                    <dd className="font-mono">{log.userId || '-'}</dd>
                                  </div>
                                  <div className="flex justify-between">
                                    <dt className="text-gray-500 dark:text-gray-400">Tenant ID:</dt>
                                    <dd className="font-mono">{log.tenantId || '-'}</dd>
                                  </div>
                                </dl>
                              </div>
                              
                              <div>
                                <h4 className="font-semibold mb-2">Request Details</h4>
                                <dl className="space-y-1">
                                  <div className="flex justify-between">
                                    <dt className="text-gray-500 dark:text-gray-400">Method:</dt>
                                    <dd className="font-mono">{log.method || '-'}</dd>
                                  </div>
                                  <div className="flex justify-between">
                                    <dt className="text-gray-500 dark:text-gray-400">Path:</dt>
                                    <dd className="font-mono">{log.path || '-'}</dd>
                                  </div>
                                  <div className="flex justify-between">
                                    <dt className="text-gray-500 dark:text-gray-400">Status:</dt>
                                    <dd className="font-mono">{log.statusCode || '-'}</dd>
                                  </div>
                                  <div className="flex justify-between">
                                    <dt className="text-gray-500 dark:text-gray-400">IP Address:</dt>
                                    <dd className="font-mono">{log.ip || '-'}</dd>
                                  </div>
                                </dl>
                              </div>
                            </div>
                            
                            {log.metadata && (
                              <div className="mt-4">
                                <h4 className="font-semibold mb-2">Metadata</h4>
                                <pre className="text-xs bg-background p-2 rounded border overflow-x-auto">
                                  {JSON.stringify(log.metadata, null, 2)}
                                </pre>
                              </div>
                            )}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </CardContent>
            </Card>
          </TabsContent>
        </Tabs>

        {/* Pagination */}
        {(query.offset > 0 || logs.length === query.limit) && (
          <div className="flex justify-center mt-6">
            <div className="flex items-center space-x-2">
              <Button
                variant="outline"
                disabled={query.offset === 0}
                onClick={() => setQuery(prev => ({ ...prev, offset: Math.max(0, prev.offset - prev.limit) }))}
                data-testid="button-prev-page"
              >
                Previous
              </Button>
              <span className="text-sm text-gray-500 dark:text-gray-400">
                {query.offset + 1} – {query.offset + logs.length}
                {logs.length < query.limit ? " (last page)" : ""}
              </span>
              <Button
                variant="outline"
                disabled={logs.length < query.limit}
                onClick={() => setQuery(prev => ({ ...prev, offset: prev.offset + prev.limit }))}
                data-testid="button-next-page"
              >
                Next
              </Button>
            </div>
          </div>
        )}

        {/* Detailed Log View Dialog */}
        <Dialog open={isDetailOpen} onOpenChange={setIsDetailOpen}>
          <DialogContent className="max-w-4xl max-h-[90vh] overflow-y-auto">
            <DialogHeader>
              <DialogTitle>Log Entry Details</DialogTitle>
            </DialogHeader>
            {selectedLog && (
              <div className="space-y-6">
                <div className="grid grid-cols-2 gap-4">
                  <div>
                    <label className="text-sm font-semibold">Timestamp</label>
                    <p className="font-mono">{formatTimestamp(selectedLog.timestamp)}</p>
                  </div>
                  <div>
                    <label className="text-sm font-semibold">Level</label>
                    <Badge className={getLogLevelColor(selectedLog.level)}>
                      {(selectedLog.level || 'info').toUpperCase()}
                    </Badge>
                  </div>
                </div>
                
                <div>
                  <label className="text-sm font-semibold">Message</label>
                  <p className="bg-muted p-3 rounded text-sm font-mono">
                    {selectedLog.message}
                  </p>
                </div>
                
                {selectedLog.stack && (
                  <div>
                    <label className="text-sm font-semibold">Stack Trace</label>
                    <pre className="bg-red-50 dark:bg-red-900/20 p-3 rounded text-xs font-mono overflow-x-auto">
                      {selectedLog.stack}
                    </pre>
                  </div>
                )}
                
                <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                  <div>
                    <h3 className="font-semibold mb-3">System Information</h3>
                    <dl className="space-y-2 text-sm">
                      <div className="flex justify-between">
                        <dt className="text-gray-500 dark:text-gray-400">Service:</dt>
                        <dd className="font-mono">{selectedLog.service || '-'}</dd>
                      </div>
                      <div className="flex justify-between">
                        <dt className="text-gray-500 dark:text-gray-400">Component:</dt>
                        <dd className="font-mono">{selectedLog.component || '-'}</dd>
                      </div>
                      <div className="flex justify-between">
                        <dt className="text-gray-500 dark:text-gray-400">Operation:</dt>
                        <dd className="font-mono">{selectedLog.operation || '-'}</dd>
                      </div>
                      <div className="flex justify-between">
                        <dt className="text-gray-500 dark:text-gray-400">Duration:</dt>
                        <dd className="font-mono">{formatDuration(selectedLog.duration)}</dd>
                      </div>
                    </dl>
                  </div>
                  
                  <div>
                    <h3 className="font-semibold mb-3">Request Information</h3>
                    <dl className="space-y-2 text-sm">
                      <div className="flex justify-between">
                        <dt className="text-gray-500 dark:text-gray-400">Request ID:</dt>
                        <dd className="font-mono">{selectedLog.requestId || '-'}</dd>
                      </div>
                      <div className="flex justify-between">
                        <dt className="text-gray-500 dark:text-gray-400">Correlation ID:</dt>
                        <dd className="font-mono">{selectedLog.correlationId || '-'}</dd>
                      </div>
                      <div className="flex justify-between">
                        <dt className="text-gray-500 dark:text-gray-400">User ID:</dt>
                        <dd className="font-mono">{selectedLog.userId || '-'}</dd>
                      </div>
                      <div className="flex justify-between">
                        <dt className="text-gray-500 dark:text-gray-400">Tenant ID:</dt>
                        <dd className="font-mono">{selectedLog.tenantId || '-'}</dd>
                      </div>
                      <div className="flex justify-between">
                        <dt className="text-gray-500 dark:text-gray-400">IP Address:</dt>
                        <dd className="font-mono">{selectedLog.ip || '-'}</dd>
                      </div>
                    </dl>
                  </div>
                </div>
                
                {selectedLog.metadata && (
                  <div>
                    <label className="text-sm font-semibold">Metadata</label>
                    <pre className="bg-muted p-3 rounded text-xs font-mono overflow-x-auto mt-2">
                      {JSON.stringify(selectedLog.metadata, null, 2)}
                    </pre>
                  </div>
                )}
              </div>
            )}
          </DialogContent>
        </Dialog>
      </div>
    </div>
    </RoleGuard>
  );
}