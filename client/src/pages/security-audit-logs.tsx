import { useState, useEffect } from "react";
import { apiRequest } from "@/lib/queryClient";
import { useQuery } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { useToast } from "@/hooks/use-toast";
import SIEMNavigation from "@/components/SIEMNavigation";
import { RoleGuard } from "@/components/RoleGuard";
import {
  Shield,
  Search,
  RefreshCw,
  AlertTriangle,
  CheckCircle,
  XCircle,
  Clock,
  Filter,
  ChevronLeft,
  ChevronRight,
  LogIn,
  MapPin,
  Eye,
} from "lucide-react";

interface SecurityAuditEvent {
  id: number;
  eventType: string;
  severity: string;
  source: string;
  description: string;
  details: any;
  userId: string | null;
  tenantId: string | null;
  ipAddress: string | null;
  userAgent: string | null;
  resourceType: string | null;
  resourceId: string | null;
  outcome: string | null;
  createdAt: string;
}

interface LoginEvent {
  id: number;
  userId: string | null;
  tenantId: string | null;
  email: string | null;
  ipAddress: string | null;
  userAgent: string | null;
  success: boolean;
  failureReason: string | null;
  authMethod: string | null;
  geoLocation: string | null;
  suspicious: boolean;
  suspiciousReasons: string[] | null;
  createdAt: string;
}

const SEVERITY_COLORS: Record<string, string> = {
  critical: "bg-red-600 text-white dark:bg-red-700",
  high: "bg-orange-500 text-white dark:bg-orange-600",
  medium: "bg-yellow-500 text-black dark:bg-yellow-600 dark:text-black",
  low: "bg-green-600 text-white dark:bg-green-700",
};

const SEVERITY_DOT: Record<string, string> = {
  critical: "bg-red-500",
  high: "bg-orange-500",
  medium: "bg-yellow-500",
  low: "bg-green-500",
};

const PAGE_SIZE = 20;

export default function SecurityAuditLogs() {
  const { toast } = useToast();
  const [activeTab, setActiveTab] = useState("events");
  const [searchQuery, setSearchQuery] = useState("");
  const [severityFilter, setSeverityFilter] = useState("all");
  const [eventTypeFilter, setEventTypeFilter] = useState("all");
  const [outcomeFilter, setOutcomeFilter] = useState("all");
  const [eventsPage, setEventsPage] = useState(1);
  const [loginsPage, setLoginsPage] = useState(1);

  // Debounce the search box: it drives a server request, so firing per keystroke
  // would hammer the API.
  const [debouncedSearch, setDebouncedSearch] = useState("");
  useEffect(() => {
    const t = setTimeout(() => setDebouncedSearch(searchQuery.trim()), 350);
    return () => clearTimeout(t);
  }, [searchQuery]);
  // Any filter change returns to page 1 (an out-of-range page would render empty).
  useEffect(() => { setEventsPage(1); }, [debouncedSearch, severityFilter, eventTypeFilter, outcomeFilter]);
  useEffect(() => { setLoginsPage(1); }, [debouncedSearch]);

  // ── Server-side filtering + pagination ──────────────────────────────────────
  // Audit tables grow without bound; the page used to fetch a capped slice and
  // filter/paginate it in the browser, so matches beyond the cap were invisible
  // and the counts under-reported. Everything below is computed server-side.
  const eventsParams = new URLSearchParams();
  if (severityFilter !== "all") eventsParams.set("severity", severityFilter);
  if (eventTypeFilter !== "all") eventsParams.set("eventType", eventTypeFilter);
  if (outcomeFilter !== "all") eventsParams.set("outcome", outcomeFilter);
  if (debouncedSearch) eventsParams.set("search", debouncedSearch);
  eventsParams.set("limit", String(PAGE_SIZE));
  eventsParams.set("offset", String((eventsPage - 1) * PAGE_SIZE));

  const { data: eventsResult, isLoading: eventsLoading, isError: eventsError, refetch: refetchEvents, isFetching: eventsFetching } =
    useQuery<{ items: SecurityAuditEvent[]; total: number }>({
      queryKey: ["/api/security/audit-events", eventsParams.toString()],
      queryFn: async () => {
        const res = await apiRequest(`/api/security/audit-events?${eventsParams.toString()}`, "GET");
        const items = await res.json();
        const total = parseInt(res.headers.get("X-Total-Count") || "0", 10);
        return { items: Array.isArray(items) ? items : [], total: Number.isFinite(total) ? total : 0 };
      },
      refetchInterval: 60000,
      placeholderData: (prev) => prev,
    });

  const loginsParams = new URLSearchParams();
  // Forward the search term, same as the events tab above. Without this the
  // logins tab rendered a search box that silently did nothing.
  if (debouncedSearch) loginsParams.set("search", debouncedSearch);
  loginsParams.set("limit", String(PAGE_SIZE));
  loginsParams.set("offset", String((loginsPage - 1) * PAGE_SIZE));

  const { data: loginsResult, isLoading: loginsLoading, isError: loginsError, refetch: refetchLogins, isFetching: loginsFetching } =
    useQuery<{ items: LoginEvent[]; total: number }>({
      queryKey: ["/api/security/login-events", loginsParams.toString()],
      queryFn: async () => {
        const res = await apiRequest(`/api/security/login-events?${loginsParams.toString()}`, "GET");
        const items = await res.json();
        const total = parseInt(res.headers.get("X-Total-Count") || "0", 10);
        return { items: Array.isArray(items) ? items : [], total: Number.isFinite(total) ? total : 0 };
      },
      refetchInterval: 60000,
      placeholderData: (prev) => prev,
    });

  // Filter dropdown options come from the whole table, not the loaded page.
  const { data: facets } = useQuery<{ eventTypes: string[]; outcomes: string[] }>({
    queryKey: ["/api/security/audit-events/facets"],
    staleTime: 60_000,
    retry: false,
  });

  // Stat cards: server-side counts, correct across the whole table.
  const useCount = (path: string) =>
    useQuery<{ count: number }>({ queryKey: [path], refetchInterval: 60000, retry: false }).data?.count ?? 0;
  const criticalCount = useCount("/api/security/audit-events/count?severity=critical");
  const highCount = useCount("/api/security/audit-events/count?severity=high");
  const failedLogins = useCount("/api/security/login-events/count?success=false");
  const suspiciousLogins = useCount("/api/security/login-events/count?suspicious=true");

  const paginatedEvents = eventsResult?.items ?? [];
  const totalEvents = eventsResult?.total ?? 0;
  const totalEventsPages = Math.max(1, Math.ceil(totalEvents / PAGE_SIZE));
  const paginatedLogins = loginsResult?.items ?? [];
  const totalLogins = loginsResult?.total ?? 0;
  const totalLoginsPages = Math.max(1, Math.ceil(totalLogins / PAGE_SIZE));
  const eventTypes = facets?.eventTypes ?? [];
  const outcomes = facets?.outcomes ?? [];

  const handleRefresh = () => {
    refetchEvents();
    refetchLogins();
    toast({ title: "Refreshing", description: "Fetching latest audit data..." });
  };

  if (eventsError) {
    return (
      <div className="min-h-screen bg-gray-50 dark:bg-gray-950 flex items-center justify-center">
        <p className="text-red-500 text-lg">Failed to load security audit logs. Please refresh the page.</p>
      </div>
    );
  }

  if (eventsLoading && loginsLoading) {
    return (
      <div className="min-h-screen bg-gray-50 dark:bg-gray-950 flex items-center justify-center">
        <div className="text-center">
          <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-cyan-400 mx-auto mb-4"></div>
          <p className="text-gray-500 dark:text-gray-400">Loading security audit logs...</p>
        </div>
      </div>
    );
  }

  return (
    <RoleGuard minimum="admin" fallback="page">
    <div className="min-h-screen bg-gray-50 dark:bg-gray-950">
      <SIEMNavigation title="Security Audit Logs" icon={Shield} backTo="/">
        <Button
          variant="outline"
          size="sm"
          onClick={handleRefresh}
          disabled={eventsFetching || loginsFetching}
          className="border-gray-300 dark:border-gray-700 text-gray-700 dark:text-gray-300 hover:bg-gray-100 dark:hover:bg-gray-800"
        >
          <RefreshCw className={`h-4 w-4 mr-2 ${eventsFetching || loginsFetching ? "animate-spin" : ""}`} />
          Refresh
        </Button>
      </SIEMNavigation>

      <main className="container mx-auto px-4 py-6 space-y-6">
        <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
          <Card className="bg-white dark:bg-gray-900 border-gray-200 dark:border-gray-800">
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-medium flex items-center gap-2 text-gray-700 dark:text-gray-300">
                <Shield className="h-4 w-4 text-cyan-500" />
                Total Events
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="text-4xl font-bold text-gray-900 dark:text-white">{totalEvents.toLocaleString()}</div>
              <p className="text-xs text-gray-500 dark:text-gray-400 mt-1">Security audit events</p>
            </CardContent>
          </Card>

          <Card className="bg-white dark:bg-gray-900 border-gray-200 dark:border-red-900/50">
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-medium flex items-center gap-2 text-gray-700 dark:text-gray-300">
                <AlertTriangle className="h-4 w-4 text-red-500" />
                Critical / High
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="text-4xl font-bold text-red-600 dark:text-red-400">{criticalCount + highCount}</div>
              <p className="text-xs text-gray-500 dark:text-gray-400 mt-1">
                {criticalCount} critical, {highCount} high severity
              </p>
            </CardContent>
          </Card>

          <Card className="bg-white dark:bg-gray-900 border-gray-200 dark:border-gray-800">
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-medium flex items-center gap-2 text-gray-700 dark:text-gray-300">
                <XCircle className="h-4 w-4 text-orange-500" />
                Failed Logins
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="text-4xl font-bold text-orange-600 dark:text-orange-400">{failedLogins}</div>
              <p className="text-xs text-gray-500 dark:text-gray-400 mt-1">Authentication failures</p>
            </CardContent>
          </Card>

          <Card className="bg-white dark:bg-gray-900 border-gray-200 dark:border-yellow-900/50">
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-medium flex items-center gap-2 text-gray-700 dark:text-gray-300">
                <Eye className="h-4 w-4 text-yellow-500" />
                Suspicious
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="text-4xl font-bold text-yellow-600 dark:text-yellow-400">{suspiciousLogins}</div>
              <p className="text-xs text-gray-500 dark:text-gray-400 mt-1">Suspicious login attempts</p>
            </CardContent>
          </Card>
        </div>

        <Tabs value={activeTab} onValueChange={(v) => { setActiveTab(v); setSearchQuery(""); }}>
          <TabsList className="bg-gray-100 dark:bg-gray-900 border border-gray-200 dark:border-gray-800">
            <TabsTrigger value="events" className="data-[state=active]:bg-cyan-600 data-[state=active]:text-white dark:data-[state=active]:bg-cyan-700">
              <Shield className="h-4 w-4 mr-2" />
              Security Events
            </TabsTrigger>
            <TabsTrigger value="logins" className="data-[state=active]:bg-cyan-600 data-[state=active]:text-white dark:data-[state=active]:bg-cyan-700">
              <LogIn className="h-4 w-4 mr-2" />
              Login History
            </TabsTrigger>
          </TabsList>

          <TabsContent value="events" className="space-y-4">
            <Card className="bg-white dark:bg-gray-900 border-gray-200 dark:border-gray-800">
              <CardHeader className="pb-3">
                <div className="flex flex-col md:flex-row md:items-center gap-3">
                  <div className="relative flex-1">
                    <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-gray-500 dark:text-gray-400" />
                    <Input
                      placeholder="Search events by type, description, source, IP..."
                      value={searchQuery}
                      onChange={(e) => { setSearchQuery(e.target.value); setEventsPage(1); }}
                      className="pl-10 bg-gray-50 dark:bg-gray-800 border-gray-300 dark:border-gray-700 text-gray-900 dark:text-gray-100"
                    />
                  </div>
                  <div className="flex items-center gap-2 flex-wrap">
                    <Filter className="h-4 w-4 text-gray-500 dark:text-gray-400 hidden md:block" />
                    <Select value={severityFilter} onValueChange={(v) => { setSeverityFilter(v); setEventsPage(1); }}>
                      <SelectTrigger className="w-[130px] bg-gray-50 dark:bg-gray-800 border-gray-300 dark:border-gray-700 text-gray-900 dark:text-gray-100">
                        <SelectValue placeholder="Severity" />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="all">All Severity</SelectItem>
                        <SelectItem value="critical">Critical</SelectItem>
                        <SelectItem value="high">High</SelectItem>
                        <SelectItem value="medium">Medium</SelectItem>
                        <SelectItem value="low">Low</SelectItem>
                      </SelectContent>
                    </Select>
                    <Select value={eventTypeFilter} onValueChange={(v) => { setEventTypeFilter(v); setEventsPage(1); }}>
                      <SelectTrigger className="w-[150px] bg-gray-50 dark:bg-gray-800 border-gray-300 dark:border-gray-700 text-gray-900 dark:text-gray-100">
                        <SelectValue placeholder="Event Type" />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="all">All Types</SelectItem>
                        {eventTypes.map((type) => (
                          <SelectItem key={type} value={type}>{type}</SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                    <Select value={outcomeFilter} onValueChange={(v) => { setOutcomeFilter(v); setEventsPage(1); }}>
                      <SelectTrigger className="w-[130px] bg-gray-50 dark:bg-gray-800 border-gray-300 dark:border-gray-700 text-gray-900 dark:text-gray-100">
                        <SelectValue placeholder="Outcome" />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="all">All Outcomes</SelectItem>
                        {outcomes.map((outcome) => (
                          <SelectItem key={outcome} value={outcome!}>{outcome}</SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                </div>
              </CardHeader>
              <CardContent className="p-0">
                <div className="overflow-x-auto">
                  <Table>
                    <TableHeader>
                      <TableRow className="border-gray-200 dark:border-gray-800 hover:bg-transparent">
                        <TableHead className="text-gray-600 dark:text-gray-400">Time</TableHead>
                        <TableHead className="text-gray-600 dark:text-gray-400">Event Type</TableHead>
                        <TableHead className="text-gray-600 dark:text-gray-400">Severity</TableHead>
                        <TableHead className="text-gray-600 dark:text-gray-400">Source</TableHead>
                        <TableHead className="text-gray-600 dark:text-gray-400">User</TableHead>
                        <TableHead className="text-gray-600 dark:text-gray-400">IP Address</TableHead>
                        <TableHead className="text-gray-600 dark:text-gray-400">Outcome</TableHead>
                        <TableHead className="text-gray-600 dark:text-gray-400">Description</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {paginatedEvents.length === 0 ? (
                        <TableRow>
                          <TableCell colSpan={8} className="text-center py-12 text-gray-500 dark:text-gray-400">
                            <Shield className="h-8 w-8 mx-auto mb-2 opacity-50" />
                            No security events found
                          </TableCell>
                        </TableRow>
                      ) : (
                        paginatedEvents.map((event) => (
                          <TableRow key={event.id} className="border-gray-200 dark:border-gray-800 hover:bg-gray-50 dark:hover:bg-gray-800/50">
                            <TableCell className="text-gray-700 dark:text-gray-300 whitespace-nowrap">
                              <div className="flex items-center gap-1.5">
                                <Clock className="h-3 w-3 text-gray-500 dark:text-gray-400" />
                                <span className="text-xs">{event.createdAt && !isNaN(new Date(event.createdAt).getTime()) ? new Date(event.createdAt).toLocaleString() : "—"}</span>
                              </div>
                            </TableCell>
                            <TableCell>
                              <Badge variant="outline" className="border-cyan-500/30 text-cyan-700 dark:text-cyan-400 bg-cyan-50 dark:bg-cyan-950/30 text-xs">
                                {event.eventType}
                              </Badge>
                            </TableCell>
                            <TableCell>
                              <Badge className={`${SEVERITY_COLORS[event.severity] || "bg-gray-500 text-white"} text-xs`}>
                                <span className={`inline-block w-1.5 h-1.5 rounded-full mr-1.5 ${SEVERITY_DOT[event.severity] || "bg-gray-300"}`} />
                                {event.severity}
                              </Badge>
                            </TableCell>
                            <TableCell className="text-gray-700 dark:text-gray-300 text-sm">{event.source || "—"}</TableCell>
                            <TableCell className="text-gray-700 dark:text-gray-300 text-sm">{event.details?.email || event.details?.username || event.userId || "—"}</TableCell>
                            <TableCell className="text-gray-700 dark:text-gray-300 text-sm font-mono text-xs">{event.ipAddress || "—"}</TableCell>
                            <TableCell>
                              {event.outcome === "success" ? (
                                <Badge variant="outline" className="border-green-500/30 text-green-700 dark:text-green-400 bg-green-50 dark:bg-green-950/30 text-xs">
                                  <CheckCircle className="h-3 w-3 mr-1" />
                                  success
                                </Badge>
                              ) : event.outcome === "failure" ? (
                                <Badge variant="outline" className="border-red-500/30 text-red-700 dark:text-red-400 bg-red-50 dark:bg-red-950/30 text-xs">
                                  <XCircle className="h-3 w-3 mr-1" />
                                  failure
                                </Badge>
                              ) : (
                                <span className="text-gray-500 dark:text-gray-400 text-sm">{event.outcome || "—"}</span>
                              )}
                            </TableCell>
                            <TableCell className="text-gray-700 dark:text-gray-300 text-sm max-w-[250px] truncate">{event.description || "—"}</TableCell>
                          </TableRow>
                        ))
                      )}
                    </TableBody>
                  </Table>
                </div>

                {totalEvents > PAGE_SIZE && (
                  <div className="flex items-center justify-between px-4 py-3 border-t border-gray-200 dark:border-gray-800">
                    <p className="text-sm text-gray-500 dark:text-gray-400">
                      Showing {(eventsPage - 1) * PAGE_SIZE + 1}–{Math.min(eventsPage * PAGE_SIZE, totalEvents)} of {totalEvents.toLocaleString()}
                    </p>
                    <div className="flex items-center gap-2">
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={() => setEventsPage((p) => Math.max(1, p - 1))}
                        disabled={eventsPage === 1}
                        className="border-gray-300 dark:border-gray-700"
                        aria-label="Previous page"
                      >
                        <ChevronLeft className="h-4 w-4" />
                      </Button>
                      <span className="text-sm text-gray-600 dark:text-gray-400">
                        {eventsPage} / {totalEventsPages}
                      </span>
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={() => setEventsPage((p) => Math.min(totalEventsPages, p + 1))}
                        disabled={eventsPage === totalEventsPages}
                        className="border-gray-300 dark:border-gray-700"
                        aria-label="Next page"
                      >
                        <ChevronRight className="h-4 w-4" />
                      </Button>
                    </div>
                  </div>
                )}
              </CardContent>
            </Card>
          </TabsContent>

          <TabsContent value="logins" className="space-y-4">
            <Card className="bg-white dark:bg-gray-900 border-gray-200 dark:border-gray-800">
              <CardHeader className="pb-3">
                <div className="relative">
                  <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-gray-500 dark:text-gray-400" />
                  <Input
                    placeholder="Search by email, IP address, location..."
                    value={searchQuery}
                    onChange={(e) => { setSearchQuery(e.target.value); setLoginsPage(1); }}
                    className="pl-10 bg-gray-50 dark:bg-gray-800 border-gray-300 dark:border-gray-700 text-gray-900 dark:text-gray-100"
                  />
                </div>
              </CardHeader>
              <CardContent className="p-0">
                <div className="overflow-x-auto">
                  <Table>
                    <TableHeader>
                      <TableRow className="border-gray-200 dark:border-gray-800 hover:bg-transparent">
                        <TableHead className="text-gray-600 dark:text-gray-400">Time</TableHead>
                        <TableHead className="text-gray-600 dark:text-gray-400">Email</TableHead>
                        <TableHead className="text-gray-600 dark:text-gray-400">Status</TableHead>
                        <TableHead className="text-gray-600 dark:text-gray-400">Auth Method</TableHead>
                        <TableHead className="text-gray-600 dark:text-gray-400">IP Address</TableHead>
                        <TableHead className="text-gray-600 dark:text-gray-400">Location</TableHead>
                        <TableHead className="text-gray-600 dark:text-gray-400">Suspicious</TableHead>
                        <TableHead className="text-gray-600 dark:text-gray-400">Details</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {loginsError ? (
                        <TableRow>
                          <TableCell colSpan={8} className="text-center py-12 text-red-500">
                            <LogIn className="h-8 w-8 mx-auto mb-2 opacity-50" />
                            Failed to load login events — the counts above may be incomplete. Try refreshing.
                          </TableCell>
                        </TableRow>
                      ) : paginatedLogins.length === 0 ? (
                        <TableRow>
                          <TableCell colSpan={8} className="text-center py-12 text-gray-500 dark:text-gray-400">
                            <LogIn className="h-8 w-8 mx-auto mb-2 opacity-50" />
                            No login events found
                          </TableCell>
                        </TableRow>
                      ) : (
                        paginatedLogins.map((event) => (
                          <TableRow
                            key={event.id}
                            className={`border-gray-200 dark:border-gray-800 hover:bg-gray-50 dark:hover:bg-gray-800/50 ${
                              event.suspicious ? "bg-red-50/50 dark:bg-red-950/20" : ""
                            }`}
                          >
                            <TableCell className="text-gray-700 dark:text-gray-300 whitespace-nowrap">
                              <div className="flex items-center gap-1.5">
                                <Clock className="h-3 w-3 text-gray-500 dark:text-gray-400" />
                                <span className="text-xs">{event.createdAt && !isNaN(new Date(event.createdAt).getTime()) ? new Date(event.createdAt).toLocaleString() : "—"}</span>
                              </div>
                            </TableCell>
                            <TableCell className="text-gray-700 dark:text-gray-300 text-sm">{event.email || event.userId || "—"}</TableCell>
                            <TableCell>
                              {event.success ? (
                                <Badge variant="outline" className="border-green-500/30 text-green-700 dark:text-green-400 bg-green-50 dark:bg-green-950/30 text-xs">
                                  <CheckCircle className="h-3 w-3 mr-1" />
                                  Success
                                </Badge>
                              ) : (
                                <Badge variant="outline" className="border-red-500/30 text-red-700 dark:text-red-400 bg-red-50 dark:bg-red-950/30 text-xs">
                                  <XCircle className="h-3 w-3 mr-1" />
                                  Failed
                                </Badge>
                              )}
                            </TableCell>
                            <TableCell className="text-gray-700 dark:text-gray-300 text-sm">{event.authMethod || "—"}</TableCell>
                            <TableCell className="text-gray-700 dark:text-gray-300 text-sm font-mono text-xs">{event.ipAddress || "—"}</TableCell>
                            <TableCell className="text-gray-700 dark:text-gray-300 text-sm">
                              {event.geoLocation ? (
                                <div className="flex items-center gap-1">
                                  <MapPin className="h-3 w-3 text-gray-500 dark:text-gray-400" />
                                  {event.geoLocation}
                                </div>
                              ) : "—"}
                            </TableCell>
                            <TableCell>
                              {event.suspicious ? (
                                <Badge className="bg-red-600 text-white dark:bg-red-700 text-xs">
                                  <AlertTriangle className="h-3 w-3 mr-1" />
                                  Suspicious
                                </Badge>
                              ) : (
                                <span className="text-gray-500 dark:text-gray-400 text-xs">—</span>
                              )}
                            </TableCell>
                            <TableCell className="text-gray-700 dark:text-gray-300 text-sm max-w-[200px] truncate">
                              {event.suspicious && event.suspiciousReasons
                                ? event.suspiciousReasons.join(", ")
                                : event.failureReason || "—"}
                            </TableCell>
                          </TableRow>
                        ))
                      )}
                    </TableBody>
                  </Table>
                </div>

                {totalLogins > PAGE_SIZE && (
                  <div className="flex items-center justify-between px-4 py-3 border-t border-gray-200 dark:border-gray-800">
                    <p className="text-sm text-gray-500 dark:text-gray-400">
                      Showing {(loginsPage - 1) * PAGE_SIZE + 1}–{Math.min(loginsPage * PAGE_SIZE, totalLogins)} of {totalLogins.toLocaleString()}
                    </p>
                    <div className="flex items-center gap-2">
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={() => setLoginsPage((p) => Math.max(1, p - 1))}
                        disabled={loginsPage === 1}
                        className="border-gray-300 dark:border-gray-700"
                        aria-label="Previous page"
                      >
                        <ChevronLeft className="h-4 w-4" />
                      </Button>
                      <span className="text-sm text-gray-600 dark:text-gray-400">
                        {loginsPage} / {totalLoginsPages}
                      </span>
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={() => setLoginsPage((p) => Math.min(totalLoginsPages, p + 1))}
                        disabled={loginsPage === totalLoginsPages}
                        className="border-gray-300 dark:border-gray-700"
                        aria-label="Next page"
                      >
                        <ChevronRight className="h-4 w-4" />
                      </Button>
                    </div>
                  </div>
                )}
              </CardContent>
            </Card>
          </TabsContent>
        </Tabs>
      </main>
    </div>
    </RoleGuard>
  );
}
