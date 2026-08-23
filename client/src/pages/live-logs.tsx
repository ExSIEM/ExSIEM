import { useState, useEffect, useRef, useCallback, memo } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Label } from "@/components/ui/label";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Separator } from "@/components/ui/separator";
import { tenantStreamUrl } from "@/lib/queryClient";
import {
  Activity, Pause, Play, Trash2, Download, Radio, Filter,
  AlertTriangle, Info, Bug, Zap, ChevronRight
} from "lucide-react";

interface LiveLogEntry {
  id?: string;
  /** Display time, formatted once at ingest — formatting per row per render was
   *  an Intl call × every buffered row × every batch flush. */
  timeStr?: string;
  timestamp: string;
  level: string;
  category: string;
  source: string;
  message: string;
  sourceIp?: string;
  tenantId: string;
}

const LEVEL_COLORS: Record<string, string> = {
  error:   "text-red-400 bg-red-950/30 border-red-900",
  warn:    "text-yellow-400 bg-yellow-950/30 border-yellow-900",
  warning: "text-yellow-400 bg-yellow-950/30 border-yellow-900",
  info:    "text-blue-400 bg-blue-950/30 border-blue-900",
  debug:   "text-gray-400 bg-gray-900/30 border-gray-800",
};

const LEVEL_BADGE: Record<string, string> = {
  error:   "bg-red-600 text-white",
  warn:    "bg-yellow-600 text-white",
  warning: "bg-yellow-600 text-white",
  info:    "bg-blue-600 text-white",
  debug:   "bg-gray-600 text-white",
};

const LEVEL_ICON: Record<string, typeof AlertTriangle> = {
  error:   AlertTriangle,
  warn:    AlertTriangle,
  warning: AlertTriangle,
  info:    Info,
  debug:   Bug,
};

function LevelIcon({ level }: { level: string }) {
  const Icon = LEVEL_ICON[level] ?? Info;
  return <Icon className="h-3 w-3" />;
}

// Memoized row: with up to 5,000 buffered entries, re-rendering every row on
// every batch flush (or on expanding a single row) reconciles tens of thousands
// of DOM nodes. Entry objects are immutable once ingested, so memo lets React
// skip all rows whose props didn't change.
const LogRow = memo(function LogRow({ log, isExpanded, onToggle }: {
  log: LiveLogEntry;
  isExpanded: boolean;
  onToggle: (id: string | null) => void;
}) {
  return (
    <div
      className={`border-b border-gray-900 px-3 py-1 cursor-pointer hover:bg-gray-900/50 transition-colors ${isExpanded ? "bg-gray-900/70" : ""}`}
      onClick={() => onToggle(isExpanded ? null : (log.id ?? null))}
    >
      <div className="flex items-start gap-2 min-w-0">
        <span className="text-gray-600 shrink-0 w-20 text-right">
          {log.timeStr ?? "—"}
        </span>
        <span className={`shrink-0 inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[10px] font-bold uppercase ${LEVEL_BADGE[log.level] || LEVEL_BADGE.info}`}>
          <LevelIcon level={log.level} />
          {log.level}
        </span>
        <span className="shrink-0 text-purple-400 w-20 truncate">{log.category}</span>
        <span className="shrink-0 text-cyan-400 w-24 truncate">{log.source}</span>
        {log.sourceIp && (
          <span className="shrink-0 text-gray-500 dark:text-gray-400 w-20 truncate">{log.sourceIp}</span>
        )}
        <span className={`flex-1 truncate ${isExpanded ? "whitespace-normal break-all" : ""}`}>
          {log.message}
        </span>
        <ChevronRight className={`h-3 w-3 shrink-0 text-gray-600 transition-transform ${isExpanded ? "rotate-90" : ""}`} />
      </div>
      {isExpanded && (
        <div className="mt-2 ml-24 p-2 rounded bg-gray-900 text-gray-300 space-y-1">
          <div><span className="text-gray-500 dark:text-gray-400">Timestamp: </span>{log.timestamp}</div>
          <div><span className="text-gray-500 dark:text-gray-400">Level: </span>{log.level}</div>
          <div><span className="text-gray-500 dark:text-gray-400">Category: </span>{log.category}</div>
          <div><span className="text-gray-500 dark:text-gray-400">Source: </span>{log.source}</div>
          {log.sourceIp && <div><span className="text-gray-500 dark:text-gray-400">Source IP: </span>{log.sourceIp}</div>}
          <div className="mt-1"><span className="text-gray-500 dark:text-gray-400">Message: </span><span className="whitespace-pre-wrap break-all">{log.message}</span></div>
        </div>
      )}
    </div>
  );
});

export default function LiveLogs() {
  const [logs, setLogs] = useState<LiveLogEntry[]>([]);
  const [isConnected, setIsConnected] = useState(false);
  const [isPaused, setIsPaused] = useState(false);
  const [autoScroll, setAutoScroll] = useState(true);
  const [levelFilter, setLevelFilter] = useState("all");
  const [categoryFilter, setCategoryFilter] = useState("all");
  const [searchFilter, setSearchFilter] = useState("");
  const [maxLogs, setMaxLogs] = useState(500);
  const [stats, setStats] = useState({ total: 0, errors: 0, warnings: 0 });
  const [expandedId, setExpandedId] = useState<string | null>(null);
  // Non-null when the server said this stream cannot deliver (all-tenants view,
  // FAST_LANE deployment) — rendered as a banner instead of a silent LIVE badge.
  const [streamNotice, setStreamNotice] = useState<string | null>(null);

  const esRef = useRef<EventSource | null>(null);
  const pendingRef = useRef<LiveLogEntry[]>([]);
  const frameRef = useRef<number | null>(null);
  const scrollRef = useRef<HTMLDivElement>(null);
  // Stats are tallied at push time, not flush time: the pending buffer is capped
  // (see onmessage), so counting from the flushed batch would silently
  // under-count whenever entries are dropped while the tab is hidden.
  const statsRef = useRef({ total: 0, errors: 0, warnings: 0 });
  const seqRef = useRef(0);

  // isPaused/maxLogs are client-only view concerns; reading them through refs
  // (instead of closing over the state) keeps them OUT of connect()'s deps, so
  // toggling Pause or changing the Buffer size no longer tears down and reopens
  // the EventSource — the old behaviour dropped the stream on Pause (losing logs
  // and breaking "freeze the view while the stream continues") and reconnected on
  // every buffer-size change. Only the actual server-side filters reconnect.
  const isPausedRef = useRef(isPaused);
  const maxLogsRef = useRef(maxLogs);
  useEffect(() => { isPausedRef.current = isPaused; }, [isPaused]);
  useEffect(() => { maxLogsRef.current = maxLogs; }, [maxLogs]);

  // The search box is a *server-side* filter, so every character used to tear down
  // and reopen the SSE stream — a dozen connections for one word, each losing the
  // in-flight buffer. Debounce it so only a settled query reconnects.
  const [debouncedSearch, setDebouncedSearch] = useState("");
  useEffect(() => {
    const t = setTimeout(() => setDebouncedSearch(searchFilter), 400);
    return () => clearTimeout(t);
  }, [searchFilter]);

  const buildUrl = useCallback(() => {
    const params = new URLSearchParams();
    if (levelFilter !== "all") params.set("level", levelFilter);
    if (categoryFilter !== "all") params.set("category", categoryFilter);
    if (debouncedSearch) params.set("search", debouncedSearch);
    // The selected tenant must ride in the URL. Browser EventSource cannot set a
    // custom header, so the X-Selected-Tenant that every other call in the app
    // sends is simply unavailable here — and the server's resolver falls through
    // `header || query.tenantId || body.tenantId || DEFAULT_TENANT_ID`. Without
    // this parameter a superadministrator watching "Audit Tenant B" was bound to
    // the DEFAULT tenant's stream: the page would either sit empty while Tenant B
    // events streamed elsewhere, or — worse, once cross-worker delivery works —
    // render another tenant's events under a Tenant B label. The server already
    // treats ?tenantId as an authorization SELECTOR subject to the same
    // middleware checks, not as trusted identity, so this grants nothing a
    // non-superadmin did not already have.
    //
    // Via the shared tenantStreamUrl rather than open-coded here: this page had
    // the fix and the Threat World Map did not, which is precisely how one
    // stream went on serving Default's events under another tenant's name
    // (B54-UX-003). One implementation, so the next SSE client inherits it.
    const qs = params.toString();
    return tenantStreamUrl(`/api/logs/live${qs ? `?${qs}` : ""}`);
  }, [levelFilter, categoryFilter, debouncedSearch]);

  const connect = useCallback(() => {
    if (esRef.current) {
      esRef.current.close();
      esRef.current = null;
    }
    const es = new EventSource(buildUrl());
    esRef.current = es;

    es.onopen = () => setIsConnected(true);
    es.onerror = () => setIsConnected(false);

    // The server announces at connect time whether this stream can actually
    // deliver (B48-UI-P1-03): the "all tenants" aggregate view and
    // SYSLOG_FAST_LANE deployments have no live publication, and used to
    // present a green LIVE badge over a permanently empty pane. Surface the
    // server's own explanation instead.
    es.addEventListener("status", (event) => {
      try {
        const status = JSON.parse((event as MessageEvent).data);
        setStreamNotice(status?.live === false ? String(status.message || "Live delivery is unavailable for this stream.") : null);
      } catch {}
    });

    es.onmessage = (event) => {
      if (isPausedRef.current) return;
      try {
        const entry: LiveLogEntry = JSON.parse(event.data);
        // crypto.randomUUID only exists in secure contexts; on a plain-HTTP
        // deployment it throws inside this try, every entry is silently dropped,
        // and the page sits "connected" but permanently empty.
        if (!entry.id) entry.id = crypto.randomUUID?.() ?? `e${Date.now()}-${seqRef.current++}`;
        const t = entry.timestamp ? new Date(entry.timestamp) : null;
        entry.timeStr = t && !isNaN(t.getTime())
          ? t.toLocaleTimeString("en-US", { hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit" })
          : "—";
        statsRef.current.total += 1;
        if (entry.level === "error") statsRef.current.errors += 1;
        else if (entry.level === "warn" || entry.level === "warning") statsRef.current.warnings += 1;
        pendingRef.current.push(entry);
        // Cap the pending buffer AT PUSH TIME. Browsers suspend rAF in hidden
        // tabs while the SSE stream keeps delivering, so a flush-time cap alone
        // let this buffer grow at full EPS for as long as the tab was
        // backgrounded — unbounded memory growth until the tab died.
        const overflow = pendingRef.current.length - maxLogsRef.current;
        if (overflow > 0) pendingRef.current.splice(0, overflow);

        if (frameRef.current === null) {
          frameRef.current = requestAnimationFrame(() => {
            frameRef.current = null;
            const batch = pendingRef.current.splice(0);
            if (batch.length === 0) return;
            setLogs(prev => {
              const next = [...prev, ...batch].slice(-maxLogsRef.current);
              return next;
            });
            setStats({ ...statsRef.current });
          });
        }
      } catch {}
    };
  }, [buildUrl]);

  useEffect(() => {
    connect();
    return () => {
      esRef.current?.close();
      esRef.current = null;
      // Reset the frame id after cancelling: a stale non-null id here blocked
      // all future scheduling (the `frameRef.current === null` guard), freezing
      // the view while the pending buffer kept filling.
      if (frameRef.current !== null) cancelAnimationFrame(frameRef.current);
      frameRef.current = null;
      pendingRef.current = [];
    };
  }, [connect]);

  useEffect(() => {
    if (autoScroll && scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [logs, autoScroll]);

  const handleClear = () => {
    setLogs([]);
    pendingRef.current = [];
    statsRef.current = { total: 0, errors: 0, warnings: 0 };
    setStats({ total: 0, errors: 0, warnings: 0 });
    setExpandedId(null);
  };

  const handleToggleRow = useCallback((id: string | null) => setExpandedId(id), []);

  const handleExport = () => {
    const lines = logs.map(l =>
      `${l.timestamp} [${l.level.toUpperCase()}] [${l.category}] ${l.source}: ${l.message}`
    ).join("\n");
    const blob = new Blob([lines], { type: "text/plain" });
    const a = document.createElement("a");
    const url = URL.createObjectURL(blob);
    a.href = url;
    a.download = `live-logs-${new Date().toISOString().slice(0, 19)}.txt`;
    a.click();
    // Blob URLs are pinned for the lifetime of the document; exporting a large
    // stream repeatedly without this leaks the full log text every time.
    setTimeout(() => URL.revokeObjectURL(url), 0);
  };

  return (
    <RoleGuard minimum="analyst" fallback="page">
      <div className="space-y-4 p-6">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className={`h-2.5 w-2.5 rounded-full ${!isConnected ? "bg-red-500" : streamNotice ? "bg-yellow-500" : "bg-green-500 animate-pulse"}`} />
            <h2 className="text-2xl font-bold">Live Log Stream</h2>
            {isConnected && !streamNotice && (
              <Badge variant="outline" className="text-green-400 border-green-700">
                <Radio className="h-3 w-3 mr-1" />
                LIVE
              </Badge>
            )}
            {isConnected && streamNotice && (
              <Badge variant="outline" className="text-yellow-400 border-yellow-700">
                NOT STREAMING
              </Badge>
            )}
          </div>
          <div className="flex items-center gap-2">
            <Button
              variant="outline"
              size="sm"
              onClick={() => setIsPaused(p => !p)}
              className={isPaused ? "border-yellow-600 text-yellow-400" : ""}
              data-testid="button-toggle-stream"
            >
              {isPaused ? <Play className="h-4 w-4 mr-1" /> : <Pause className="h-4 w-4 mr-1" />}
              {isPaused ? "Resume" : "Pause"}
            </Button>
            <Button variant="outline" size="sm" onClick={handleClear}>
              <Trash2 className="h-4 w-4 mr-1" /> Clear
            </Button>
            <Button variant="outline" size="sm" onClick={handleExport} disabled={logs.length === 0}>
              <Download className="h-4 w-4 mr-1" /> Export
            </Button>
          </div>
        </div>

        {streamNotice && (
          <div className="rounded-md border border-yellow-700 bg-yellow-950/40 px-3 py-2 text-sm text-yellow-300" data-testid="live-stream-notice">
            {streamNotice}
          </div>
        )}

        {/* Stats row */}
        <div className="grid grid-cols-4 gap-3">
          <Card className="bg-card/50">
            <CardContent className="p-3">
              <div className="flex items-center gap-2">
                <Activity className="h-4 w-4 text-blue-400" />
                <div>
                  <div className="text-xs text-muted-foreground">Events Received</div>
                  <div className="text-lg font-bold">{stats.total.toLocaleString()}</div>
                </div>
              </div>
            </CardContent>
          </Card>
          <Card className="bg-card/50">
            <CardContent className="p-3">
              <div className="flex items-center gap-2">
                <AlertTriangle className="h-4 w-4 text-red-400" />
                <div>
                  <div className="text-xs text-muted-foreground">Errors</div>
                  <div className="text-lg font-bold text-red-400">{stats.errors.toLocaleString()}</div>
                </div>
              </div>
            </CardContent>
          </Card>
          <Card className="bg-card/50">
            <CardContent className="p-3">
              <div className="flex items-center gap-2">
                <Zap className="h-4 w-4 text-yellow-400" />
                <div>
                  <div className="text-xs text-muted-foreground">Warnings</div>
                  <div className="text-lg font-bold text-yellow-400">{stats.warnings.toLocaleString()}</div>
                </div>
              </div>
            </CardContent>
          </Card>
          <Card className="bg-card/50">
            <CardContent className="p-3">
              <div className="flex items-center gap-2">
                <Filter className="h-4 w-4 text-purple-400" />
                <div>
                  <div className="text-xs text-muted-foreground">Displayed</div>
                  <div className="text-lg font-bold">{logs.length.toLocaleString()}</div>
                </div>
              </div>
            </CardContent>
          </Card>
        </div>

        {/* Filters */}
        <Card>
          <CardContent className="p-3">
            <div className="flex flex-wrap items-center gap-3">
              <div className="flex items-center gap-2">
                <Filter className="h-4 w-4 text-muted-foreground" />
                <span className="text-sm font-medium">Filters</span>
              </div>
              <Select value={levelFilter} onValueChange={setLevelFilter}>
                <SelectTrigger className="w-32 h-8">
                  <SelectValue placeholder="Level" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All Levels</SelectItem>
                  <SelectItem value="error">Error</SelectItem>
                  <SelectItem value="warn">Warning</SelectItem>
                  <SelectItem value="info">Info</SelectItem>
                  <SelectItem value="debug">Debug</SelectItem>
                </SelectContent>
              </Select>
              <Select value={categoryFilter} onValueChange={setCategoryFilter}>
                <SelectTrigger className="w-36 h-8">
                  <SelectValue placeholder="Category" />
                </SelectTrigger>
                <SelectContent>
                  {/* Values MUST be lowercase to match the server-side category
                      vocabulary. liveLogBus filters with an exact case-sensitive
                      compare (entry.category !== opts.categoryFilter), and every
                      category emitted by the parsers/batchLogWriter is lowercase
                      (authentication, network, endpoint, application, database,
                      firewall). Title-case values here matched nothing, so picking
                      any category silently dropped 100% of the live stream. */}
                  <SelectItem value="all">All Categories</SelectItem>
                  <SelectItem value="authentication">Authentication</SelectItem>
                  <SelectItem value="network">Network</SelectItem>
                  <SelectItem value="endpoint">Endpoint</SelectItem>
                  <SelectItem value="application">Application</SelectItem>
                  <SelectItem value="database">Database</SelectItem>
                  <SelectItem value="firewall">Firewall</SelectItem>
                </SelectContent>
              </Select>
              <Input
                placeholder="Search messages..."
                value={searchFilter}
                onChange={e => setSearchFilter(e.target.value)}
                className="h-8 w-48"
              />
              <Separator orientation="vertical" className="h-6" />
              <div className="flex items-center gap-2">
                <Switch
                  id="auto-scroll"
                  checked={autoScroll}
                  onCheckedChange={setAutoScroll}
                />
                <Label htmlFor="auto-scroll" className="text-sm">Auto-scroll</Label>
              </div>
              <div className="flex items-center gap-2">
                <Label className="text-sm text-muted-foreground">Buffer:</Label>
                <Select value={String(maxLogs)} onValueChange={v => setMaxLogs(Number(v))}>
                  <SelectTrigger className="w-24 h-8">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="100">100</SelectItem>
                    <SelectItem value="500">500</SelectItem>
                    <SelectItem value="1000">1000</SelectItem>
                    <SelectItem value="5000">5000</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>
          </CardContent>
        </Card>

        {/* Log output */}
        <Card className="flex-1">
          <CardContent className="p-0">
            <div
              ref={scrollRef}
              className="h-[calc(100vh-420px)] overflow-y-auto font-mono text-xs bg-gray-950 rounded-lg"
            >
              {logs.length === 0 ? (
                <div className="flex flex-col items-center justify-center h-40 text-muted-foreground gap-2">
                  <Radio className="h-8 w-8 animate-pulse" />
                  <span>Waiting for log events...</span>
                  {!isConnected && <span className="text-red-400 text-xs">Not connected — check server</span>}
                </div>
              ) : (
                <div>
                  {logs.map((log) => (
                    <LogRow
                      key={log.id}
                      log={log}
                      isExpanded={expandedId === log.id}
                      onToggle={handleToggleRow}
                    />
                  ))}
                </div>
              )}
            </div>
          </CardContent>
        </Card>
      </div>
    </RoleGuard>
  );
}
