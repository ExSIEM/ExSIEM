import { useState, useEffect, useRef, useCallback, useMemo, memo } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { PageContainer } from "@/components/layout/PageContainer";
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
import { formatNumber, formatTime } from "@/lib/clock";
import { useClockPreference } from "@/hooks/useClockPreference";

interface LiveLogEntry {
  id?: string;
  timestamp: string;
  level: string;
  category: string;
  source: string;
  message: string;
  sourceIp?: string;
  /** The ingest gate's security score, when the producing path computed one. */
  score?: number;
  /** Log source type: the vendor parser that recognized the event (iptables, dovecot, …). */
  sourceType?: string;
  tenantId: string;
}

/** Threat-level bands over the gate's security score. */
const SCORE_BANDS = [
  { min: 8, label: "CRIT", className: "bg-red-700 text-zinc-50" },
  { min: 5, label: "HIGH", className: "bg-orange-600 text-zinc-50" },
  { min: 3, label: "SUSP", className: "bg-yellow-700 text-zinc-50" },
] as const;
function scoreBand(score?: number) {
  if (typeof score !== "number") return null;
  return SCORE_BANDS.find((b) => score >= b.min) ?? null;
}

const LEVEL_COLORS: Record<string, string> = {
  error:   "text-red-400 bg-red-950/30 border-red-900",
  warn:    "text-yellow-400 bg-yellow-950/30 border-yellow-900",
  warning: "text-yellow-400 bg-yellow-950/30 border-yellow-900",
  info:    "text-blue-400 bg-blue-950/30 border-blue-900",
  debug:   "text-muted-foreground bg-muted/40 border-border",
};

const LEVEL_BADGE: Record<string, string> = {
  error:   "bg-red-600 text-zinc-50",
  warn:    "bg-yellow-600 text-zinc-50",
  warning: "bg-yellow-600 text-zinc-50",
  info:    "bg-blue-600 text-zinc-50",
  debug:   "bg-muted text-foreground",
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
const LogRow = memo(function LogRow({ log, isExpanded, onToggle, onFilterCategory, onFilterSource, onFilterSourceType }: {
  log: LiveLogEntry;
  isExpanded: boolean;
  onToggle: (id: string | null) => void;
  /** Click-to-filter: a row's own category/source/type become the filter. */
  onFilterCategory: (category: string) => void;
  onFilterSource: (source: string) => void;
  onFilterSourceType: (sourceType: string) => void;
}) {
  const band = scoreBand(log.score);
  // Rows are memoised, so the row subscribes to the clock itself; the formatter
  // is cached, so this is cheaper than the per-ingest Intl call it replaces.
  const { clock } = useClockPreference();
  return (
    <div
      className={`border-b border-sidebar-border px-3 py-1 cursor-pointer hover:bg-sidebar-foreground/5 transition-colors ${isExpanded ? "bg-sidebar-foreground/10" : ""}`}
      onClick={() => onToggle(isExpanded ? null : (log.id ?? null))}
    >
      <div className="flex items-start gap-2 min-w-0">
        <span className="text-muted-foreground shrink-0 w-20 text-right">
          {formatTime(log.timestamp, { clock })}
        </span>
        <span className={`shrink-0 inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[10px] font-bold uppercase ${LEVEL_BADGE[log.level] || LEVEL_BADGE.info}`}>
          <LevelIcon level={log.level} />
          {log.level}
        </span>
        {band && (
          <span className={`shrink-0 px-1.5 py-0.5 rounded text-[10px] font-bold ${band.className}`} title={`Security score ${log.score}`}>
            {band.label}
          </span>
        )}
        <span
          className="shrink-0 text-purple-400 w-20 truncate hover:underline"
          title={`Filter to category "${log.category}"`}
          onClick={(e) => { e.stopPropagation(); onFilterCategory(log.category); }}
        >{log.category}</span>
        <span
          className="shrink-0 text-cyan-400 w-24 truncate hover:underline"
          title={`Search for "${log.source}"`}
          onClick={(e) => { e.stopPropagation(); onFilterSource(log.source); }}
        >{log.source}</span>
        {log.sourceType && (
          <span
            className="shrink-0 text-amber-300/90 w-24 truncate hover:underline"
            title={`Filter to log source type "${log.sourceType}"`}
            data-testid="row-source-type"
            onClick={(e) => { e.stopPropagation(); onFilterSourceType(log.sourceType!); }}
          >{log.sourceType}</span>
        )}
        {log.sourceIp && (
          <span className="shrink-0 text-muted-foreground w-20 truncate">{log.sourceIp}</span>
        )}
        <span className={`flex-1 truncate ${isExpanded ? "whitespace-normal break-all" : ""}`}>
          {log.message}
        </span>
        <ChevronRight className={`h-3 w-3 shrink-0 text-muted-foreground transition-transform ${isExpanded ? "rotate-90" : ""}`} />
      </div>
      {isExpanded && (
        <div className="mt-2 ml-24 p-2 rounded bg-sidebar text-sidebar-foreground/80 space-y-1">
          <div><span className="text-muted-foreground">Timestamp: </span>{log.timestamp}</div>
          <div><span className="text-muted-foreground">Level: </span>{log.level}</div>
          <div><span className="text-muted-foreground">Category: </span>{log.category}</div>
          {typeof log.score === "number" && <div><span className="text-muted-foreground">Security score: </span>{log.score}</div>}
          {log.sourceType && <div><span className="text-muted-foreground">Source type: </span>{log.sourceType}</div>}
          <div><span className="text-muted-foreground">Source: </span>{log.source}</div>
          {log.sourceIp && <div><span className="text-muted-foreground">Source IP: </span>{log.sourceIp}</div>}
          <div className="mt-1"><span className="text-muted-foreground">Message: </span><span className="whitespace-pre-wrap break-all">{log.message}</span></div>
        </div>
      )}
    </div>
  );
});

/** `embedded` — rendered as a tab of a combined screen (components/layout/TabbedScreen.tsx): no page header of its own. */
export default function LiveLogs({ embedded = false }: { embedded?: boolean } = {}) {
  void embedded; // this screen draws no page header, so there is nothing to leave out
  const [logs, setLogs] = useState<LiveLogEntry[]>([]);
  const [isConnected, setIsConnected] = useState(false);
  const [isPaused, setIsPaused] = useState(false);
  const [autoScroll, setAutoScroll] = useState(true);
  // Severity chips: all four active = unfiltered. Kept as a sorted string in
  // state ("error,warn") so buildUrl's dependency compares by value.
  const ALL_LEVELS = ["error", "warn", "info", "debug"] as const;
  const [activeLevels, setActiveLevels] = useState<string[]>([...ALL_LEVELS]);
  const [categoryFilter, setCategoryFilter] = useState("all");
  const [searchFilter, setSearchFilter] = useState("");
  const [excludeFilter, setExcludeFilter] = useState("");
  // The type vocabulary is open-ended (3,881 parsers), so the dropdown is
  // built from the types actually seen in this stream, not a hardcoded list.
  const [sourceTypeFilter, setSourceTypeFilter] = useState("all");
  const [seenTypes, setSeenTypes] = useState<string[]>([]);
  const seenTypesRef = useRef<Set<string>>(new Set());
  // Threat-level floor over the gate's security score (0 = off). Entries from
  // paths that do not compute a score count as 0 and are hidden by any floor —
  // the toggle's tooltip says so rather than inventing a number for them.
  const [minScore, setMinScore] = useState(0);
  const [maxLogs, setMaxLogs] = useState(500);
  const [stats, setStats] = useState({ total: 0, errors: 0, warnings: 0, critical: 0 });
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
  const statsRef = useRef({ total: 0, errors: 0, warnings: 0, critical: 0 });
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

  // What arrived while paused, and how much of it — the number the Pause
  // button shows, so an analyst knows the frozen view is behind.
  const heldRef = useRef<LiveLogEntry[]>([]);
  const [heldWhilePaused, setHeldWhilePaused] = useState(0);

  // One frame-batched flush, shared by the stream handler and Resume: moves
  // the pending batch onto the screen and keeps the held count current.
  const scheduleFlush = useCallback(() => {
    if (frameRef.current !== null) return;
    frameRef.current = requestAnimationFrame(() => {
      frameRef.current = null;
      setHeldWhilePaused(heldRef.current.length);
      const batch = pendingRef.current.splice(0);
      if (batch.length === 0) return;
      setLogs(prev => [...prev, ...batch].slice(-maxLogsRef.current));
      setStats({ ...statsRef.current });
    });
  }, []);

  // Resume releases what was held, in arrival order, through the same flush
  // the live stream uses.
  const togglePause = () => {
    if (isPaused) {
      const held = heldRef.current.splice(0);
      if (held.length > 0) {
        pendingRef.current.push(...held);
        const overflow = pendingRef.current.length - maxLogsRef.current;
        if (overflow > 0) pendingRef.current.splice(0, overflow);
      }
      scheduleFlush();
    }
    setIsPaused(!isPaused);
  };

  // The search box is a *server-side* filter, so every character used to tear down
  // and reopen the SSE stream — a dozen connections for one word, each losing the
  // in-flight buffer. Debounce it so only a settled query reconnects.
  const [debouncedSearch, setDebouncedSearch] = useState("");
  useEffect(() => {
    const t = setTimeout(() => setDebouncedSearch(searchFilter), 400);
    return () => clearTimeout(t);
  }, [searchFilter]);
  const [debouncedExclude, setDebouncedExclude] = useState("");
  useEffect(() => {
    const t = setTimeout(() => setDebouncedExclude(excludeFilter), 400);
    return () => clearTimeout(t);
  }, [excludeFilter]);

  const levelParam = activeLevels.length === ALL_LEVELS.length ? "" : activeLevels.join(",");
  const buildUrl = useCallback(() => {
    const params = new URLSearchParams();
    if (levelParam) params.set("level", levelParam);
    if (categoryFilter !== "all") params.set("category", categoryFilter);
    if (debouncedSearch) params.set("search", debouncedSearch);
    if (debouncedExclude) params.set("exclude", debouncedExclude);
    if (minScore > 0) params.set("minScore", String(minScore));
    if (sourceTypeFilter !== "all") params.set("sourceType", sourceTypeFilter);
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
  }, [levelParam, categoryFilter, debouncedSearch, debouncedExclude, minScore, sourceTypeFilter]);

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
      try {
        const entry: LiveLogEntry = JSON.parse(event.data);
        // crypto.randomUUID only exists in secure contexts; on a plain-HTTP
        // deployment it throws inside this try, every entry is silently dropped,
        // and the page sits "connected" but permanently empty.
        if (!entry.id) entry.id = crypto.randomUUID?.() ?? `e${Date.now()}-${seqRef.current++}`;
        statsRef.current.total += 1;
        if (entry.level === "error") statsRef.current.errors += 1;
        else if (entry.level === "warn" || entry.level === "warning") statsRef.current.warnings += 1;
        if ((entry.score ?? 0) >= 8) statsRef.current.critical += 1;
        if (entry.sourceType && !seenTypesRef.current.has(entry.sourceType)) {
          seenTypesRef.current.add(entry.sourceType);
          setSeenTypes(Array.from(seenTypesRef.current).sort());
        }
        // Pause freezes the VIEW, not the stream. What arrives while paused is
        // HELD (capped at the buffer size, oldest dropped) and counted, so
        // Resume shows what happened meanwhile instead of a hole — it used to
        // drop every event on the floor, which is the opposite of the stated
        // "freeze the view while the stream continues" intent above.
        const target = isPausedRef.current ? heldRef.current : pendingRef.current;
        target.push(entry);
        // Cap the buffer AT PUSH TIME. Browsers suspend rAF in hidden tabs
        // while the SSE stream keeps delivering, so a flush-time cap alone
        // let this buffer grow at full EPS for as long as the tab was
        // backgrounded — unbounded memory growth until the tab died.
        const overflow = target.length - maxLogsRef.current;
        if (overflow > 0) target.splice(0, overflow);
        scheduleFlush();
      } catch {}
    };
  }, [buildUrl, scheduleFlush]);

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
    heldRef.current = [];
    setHeldWhilePaused(0);
    statsRef.current = { total: 0, errors: 0, warnings: 0, critical: 0 };
    setStats({ total: 0, errors: 0, warnings: 0, critical: 0 });
    setExpandedId(null);
  };

  const handleToggleRow = useCallback((id: string | null) => setExpandedId(id), []);

  // The displayed buffer is re-filtered CLIENT-side with the same predicate the
  // server applies to the stream. The server filter only gates FUTURE events —
  // rows already in the buffer stayed put, so typing an IP into Search looked
  // like it "did nothing" until enough new matching events happened to arrive.
  // searchFilter/excludeFilter are used raw (not debounced): the view narrows
  // on the first keystroke, while the debounced copies still drive the stream
  // reconnect. Level filtering mirrors the server's null-set semantics: with
  // all chips active no level predicate applies, so an entry with an unknown
  // level is still shown.
  const visibleLogs = useMemo(() => {
    const levelFilterActive = activeLevels.length !== ALL_LEVELS.length;
    const q = searchFilter.trim().toLowerCase();
    const excludeTerms = excludeFilter.toLowerCase().split(",").map((t) => t.trim()).filter(Boolean);
    const typeFilter = sourceTypeFilter === "all" ? null : sourceTypeFilter.toLowerCase();
    return logs.filter((l) => {
      if (levelFilterActive && !activeLevels.includes(l.level === "warning" ? "warn" : l.level)) return false;
      if (categoryFilter !== "all" && l.category !== categoryFilter) return false;
      if (typeFilter && (l.sourceType ?? "").toLowerCase() !== typeFilter) return false;
      if (minScore > 0 && (l.score ?? 0) < minScore) return false;
      if (q &&
          !l.message?.toLowerCase().includes(q) &&
          !l.source?.toLowerCase().includes(q) &&
          !l.sourceIp?.toLowerCase().includes(q)) return false;
      if (excludeTerms.length) {
        const hay = `${l.message ?? ""}\u0000${l.source ?? ""}\u0000${l.sourceIp ?? ""}`.toLowerCase();
        for (const t of excludeTerms) if (hay.includes(t)) return false;
      }
      return true;
    });
  }, [logs, activeLevels, categoryFilter, sourceTypeFilter, minScore, searchFilter, excludeFilter]);

  // Enter skips the 400ms debounce and reconnects the stream with the typed
  // filter NOW — the debounce exists to stop per-keystroke reconnects, not to
  // make an explicit Enter feel ignored.
  const applyFiltersNow = useCallback(() => {
    setDebouncedSearch(searchFilter);
    setDebouncedExclude(excludeFilter);
  }, [searchFilter, excludeFilter]);

  const toggleLevel = (level: string) => {
    setActiveLevels((prev) => {
      const has = prev.includes(level);
      // Never allow zero chips — an empty severity set means "show nothing",
      // which reads as a broken stream; the last chip stays on.
      if (has && prev.length === 1) return prev;
      return has ? prev.filter((l) => l !== level) : [...prev, level];
    });
  };
  const soloLevel = (level: string) => setActiveLevels([level]);
  const handleFilterCategory = useCallback((category: string) => setCategoryFilter(category), []);
  const handleFilterSource = useCallback((source: string) => setSearchFilter(source), []);
  const handleFilterSourceType = useCallback((t: string) => setSourceTypeFilter(t), []);
  const hasActiveFilters =
    activeLevels.length !== ALL_LEVELS.length || categoryFilter !== "all" ||
    searchFilter !== "" || excludeFilter !== "" || minScore > 0 || sourceTypeFilter !== "all";
  const clearFilters = () => {
    setActiveLevels([...ALL_LEVELS]);
    setCategoryFilter("all");
    setSearchFilter("");
    setExcludeFilter("");
    setMinScore(0);
    setSourceTypeFilter("all");
  };

  // Export writes what is on screen: the level, category, search and exclude
  // filters applied. It used to serialise the whole buffer, so an export taken
  // after narrowing to one host carried every unrelated row.
  const handleExport = () => {
    const lines = visibleLogs.map(l =>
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
      <PageContainer wide className="space-y-4">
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
              onClick={togglePause}
              className={isPaused ? "border-yellow-600 text-yellow-400" : ""}
              data-testid="button-toggle-stream"
              title={isPaused ? "Resume and show what arrived while paused" : "Freeze the view; the stream keeps arriving and is shown on Resume"}
            >
              {isPaused ? <Play className="h-4 w-4 mr-1" /> : <Pause className="h-4 w-4 mr-1" />}
              {isPaused ? "Resume" : "Pause"}
            </Button>
            {isPaused && heldWhilePaused > 0 && (
              <Badge variant="outline" className="text-yellow-400 border-yellow-700" data-testid="badge-held-while-paused">
                {heldWhilePaused} new while paused
              </Badge>
            )}
            <Button variant="outline" size="sm" onClick={handleClear}>
              <Trash2 className="h-4 w-4 mr-1" /> Clear
            </Button>
            <Button variant="outline" size="sm" onClick={handleExport} disabled={visibleLogs.length === 0}>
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
                  <div className="text-lg font-bold">{formatNumber(stats.total)}</div>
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
                  <div className="text-lg font-bold text-red-400">{formatNumber(stats.errors)}</div>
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
                  <div className="text-lg font-bold text-yellow-400">{formatNumber(stats.warnings)}</div>
                </div>
              </div>
            </CardContent>
          </Card>
          <Card className="bg-card/50">
            <CardContent className="p-3">
              <div className="flex items-center gap-2">
                <AlertTriangle className="h-4 w-4 text-red-500" />
                <div>
                  <div className="text-xs text-muted-foreground">Critical (score 8+)</div>
                  <div className="text-lg font-bold text-red-500">{formatNumber(stats.critical)}</div>
                  <div className="text-[10px] text-muted-foreground">{formatNumber(visibleLogs.length)} of {formatNumber(logs.length)} buffered shown</div>
                </div>
              </div>
            </CardContent>
          </Card>
        </div>

        {/* Filters */}
        <Card>
          <CardContent className="p-3 space-y-2">
            <div className="flex flex-wrap items-center gap-3">
              <div className="flex items-center gap-2">
                <Filter className="h-4 w-4 text-muted-foreground" />
                <span className="text-sm font-medium">Severity</span>
              </div>
              {/* Multi-select severity chips with live counts. Double-purpose:
                  click toggles, the counts show what the stream is carrying. */}
              <div className="flex items-center gap-1" data-testid="severity-chips">
                {ALL_LEVELS.map((level) => {
                  const active = activeLevels.includes(level);
                  const count = level === "error" ? stats.errors : level === "warn" ? stats.warnings : undefined;
                  return (
                    <button
                      key={level}
                      type="button"
                      onClick={() => toggleLevel(level)}
                      onDoubleClick={() => soloLevel(level)}
                      title={`Toggle ${level} (double-click to solo)`}
                      data-testid={`chip-level-${level}`}
                      className={`px-2 py-0.5 rounded-full text-[11px] font-semibold uppercase border transition-colors ${
                        active ? (LEVEL_BADGE[level] || LEVEL_BADGE.info) + " border-transparent" :
                        "bg-transparent text-muted-foreground border-border opacity-50"
                      }`}
                    >
                      {level}{count !== undefined ? ` ${formatNumber(count)}` : ""}
                    </button>
                  );
                })}
              </div>
              <Separator orientation="vertical" className="h-6" />
              {/* Threat-level floor over the gate's security score. Entries from
                  paths that don't compute a score count as 0 — any floor hides
                  them, which the tooltip states outright. */}
              <div className="flex items-center gap-1" data-testid="threat-filter"
                   title="Floor on the ingest gate's security score. Events from paths that don't compute a score are hidden by any floor.">
                <span className="text-sm font-medium mr-1">Threat</span>
                {[["All", 0], ["Suspicious 3+", 3], ["High 5+", 5], ["Critical 8+", 8]].map(([label, v]) => (
                  <button
                    key={String(v)}
                    type="button"
                    onClick={() => setMinScore(Number(v))}
                    data-testid={`chip-score-${v}`}
                    className={`px-2 py-0.5 rounded-full text-[11px] font-semibold border transition-colors ${
                      minScore === Number(v)
                        ? (Number(v) >= 8 ? "bg-red-700 text-zinc-50" : Number(v) >= 5 ? "bg-orange-600 text-zinc-50" : Number(v) >= 3 ? "bg-yellow-700 text-zinc-50" : "bg-blue-600 text-zinc-50") + " border-transparent"
                        : "bg-transparent text-muted-foreground border-border"
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-3">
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
                  <SelectItem value="security">Security</SelectItem>
                  <SelectItem value="network">Network</SelectItem>
                  <SelectItem value="endpoint">Endpoint</SelectItem>
                  <SelectItem value="application">Application</SelectItem>
                  <SelectItem value="database">Database</SelectItem>
                  <SelectItem value="firewall">Firewall</SelectItem>
                  <SelectItem value="ids">IDS</SelectItem>
                  <SelectItem value="user">User</SelectItem>
                  <SelectItem value="system">System</SelectItem>
                </SelectContent>
              </Select>
              <Select value={sourceTypeFilter} onValueChange={setSourceTypeFilter}>
                <SelectTrigger className="w-40 h-8" data-testid="select-source-type">
                  <SelectValue placeholder="Source type" />
                </SelectTrigger>
                <SelectContent>
                  {/* Built from the types seen in this stream — the parser
                      vocabulary is open-ended, a hardcoded list would rot. A
                      type selected via click-to-filter stays selectable even
                      after its entries age out of the buffer. */}
                  <SelectItem value="all">All Types</SelectItem>
                  {Array.from(new Set([...seenTypes, ...(sourceTypeFilter !== "all" ? [sourceTypeFilter] : [])])).sort().map((t) => (
                    <SelectItem key={t} value={t}>{t}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Input
                placeholder="Search message, source, or IP…"
                value={searchFilter}
                onChange={e => setSearchFilter(e.target.value)}
                onKeyDown={e => { if (e.key === "Enter") applyFiltersNow(); }}
                className="h-8 w-56"
                data-testid="input-live-search"
              />
              <Input
                placeholder="Exclude terms (comma-separated)…"
                value={excludeFilter}
                onChange={e => setExcludeFilter(e.target.value)}
                onKeyDown={e => { if (e.key === "Enter") applyFiltersNow(); }}
                className="h-8 w-56"
                data-testid="input-live-exclude"
              />
              {hasActiveFilters && (
                <Button variant="ghost" size="sm" className="h-8 text-muted-foreground" onClick={clearFilters} data-testid="button-clear-filters">
                  <Trash2 className="h-3 w-3 mr-1" /> Clear filters
                </Button>
              )}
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
              className="h-[calc(100vh-420px)] overflow-y-auto font-mono text-xs bg-sidebar rounded-lg"
            >
              {logs.length === 0 ? (
                <div className="flex flex-col items-center justify-center h-40 text-muted-foreground gap-2">
                  <Radio className="h-8 w-8 animate-pulse" />
                  <span>Waiting for log events...</span>
                  {!isConnected && <span className="text-red-400 text-xs">Not connected — check server</span>}
                </div>
              ) : visibleLogs.length === 0 ? (
                // Buffered events exist but none match — say so, instead of a pane
                // that looks identical to a dead stream.
                <div className="flex flex-col items-center justify-center h-40 text-muted-foreground gap-2" data-testid="no-matching-buffered">
                  <Filter className="h-8 w-8" />
                  <span>None of the {formatNumber(logs.length)} buffered events match the current filters.</span>
                  <span className="text-xs">New matching events will appear here as they stream in.</span>
                </div>
              ) : (
                <div>
                  {visibleLogs.map((log) => (
                    <LogRow
                      key={log.id}
                      log={log}
                      isExpanded={expandedId === log.id}
                      onToggle={handleToggleRow}
                      onFilterCategory={handleFilterCategory}
                      onFilterSource={handleFilterSource}
                      onFilterSourceType={handleFilterSourceType}
                    />
                  ))}
                </div>
              )}
            </div>
          </CardContent>
        </Card>
      </PageContainer>
    </RoleGuard>
  );
}
