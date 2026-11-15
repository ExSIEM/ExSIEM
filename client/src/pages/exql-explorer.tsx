import React, { useState, useRef, useEffect, useCallback } from "react";
import { useSearch } from "wouter";
import { RoleGuard } from "@/components/RoleGuard";
import { useQuery, useMutation } from "@tanstack/react-query";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import { copyText } from "@/lib/copyText";
import SIEMNavigation from "@/components/SIEMNavigation";
import { PageContainer } from "@/components/layout/PageContainer";
import { toCsv } from "@/lib/csv";
import { EXQL_MAX_QUERY_CHARS } from "@shared/exqlLimits";
import { searchCompleteness } from "@shared/searchCompleteness";
import { SearchCompletenessReceipt } from "@/components/SearchCompleteness";
import {
  Search, Play, Clock, HelpCircle, Terminal, BarChart3,
  ChevronRight, ChevronDown, Loader2, AlertTriangle, Zap,
  Copy, X, Download, Bookmark, BookOpen, Filter, Database,
  Shield, Users, Server, Network, Layers, FileCode, Bot,
  ChevronUp, Lock, Globe, Mail, Cloud, Activity, Cpu, Bug,
} from "lucide-react";
import { formatNumber } from "@/lib/clock";

interface ExQLResult {
  success: boolean;
  query: string;
  rows: any[];
  totalCount: number;
  executionMs: number;
  columns: string[];
  aggregation?: { groupBy: string; values: Record<string, number> };
  timechart?: { buckets: Array<{ bucket: string; count: number }> };
  format?: string;
  error?: string;
  /**
   * Non-fatal engine advisories (unknown where-field failed closed, aggregation
   * limited to the hot/warm tier, …). Rendered prominently: B36 audit
   * EXQL-B36-01 found the API reported these while this page dropped them, so
   * a filter typo produced a clean-looking empty result — a false-negative hunt.
   */
  warnings?: string[];
  /**
   * Cross-tier query plan. `totalCountIsLowerBound` is set when the fan-out
   * filled its ClickHouse page and then re-applied in memory the filters
   * ClickHouse could not evaluate — the total is then a floor, not a count, and
   * rendering it as "N results" invites an analyst to close an investigation on
   * a number that may be orders of magnitude short.
   */
  plan?: {
    tiers?: string[];
    reason?: string;
    incomplete?: boolean;
    totalCountIsLowerBound?: boolean;
    /** Tiers that should have answered and did not (rendered by the shared receipt, as on Log Search). */
    degraded?: Array<{ tier: string; error: string }>;
  };
}

interface SyntaxHelp {
  version: string;
  examples: Array<{ category: string; query: string; description: string }>;
  pipes: Array<{ name: string; syntax: string; description: string }>;
  operators: Array<{ op: string; description: string }>;
  shortcuts: Array<{ shortcut: string; description: string }>;
  sources: Array<{ source: string; description: string }>;
}

// ── category metadata ──────────────────────────────────────────────────────

const CATEGORY_META: Record<string, { icon: React.ElementType; color: string }> = {
  "Threat Hunting":        { icon: Search,    color: "text-red-400" },
  "Incident Response":     { icon: Shield,    color: "text-amber-400" },
  "User Behavior":         { icon: Users,     color: "text-violet-400" },
  "Network Analysis":      { icon: Network,   color: "text-cyan-400" },
  "Detection Engineering": { icon: FileCode,  color: "text-emerald-400" },
  "IOC / Threat Intel":    { icon: Database,  color: "text-orange-400" },
  "Infrastructure":        { icon: Server,    color: "text-blue-400" },
  "Compliance":            { icon: Layers,    color: "text-muted-foreground" },
  "Lateral Movement":      { icon: Activity,  color: "text-pink-400" },
  "Persistence":           { icon: Lock,      color: "text-yellow-400" },
  "Exfiltration":          { icon: Globe,     color: "text-rose-400" },
  "Credential Attacks":    { icon: Lock,      color: "text-purple-400" },
  "Malware":               { icon: Bug,       color: "text-red-500" },
  "Phishing":              { icon: Mail,      color: "text-amber-500" },
  "Cloud Security":        { icon: Cloud,     color: "text-sky-400" },
  "VPN / Remote":          { icon: Globe,     color: "text-teal-400" },
  "Database":              { icon: Database,  color: "text-indigo-400" },
  "Advanced Analytics":    { icon: BarChart3, color: "text-fuchsia-400" },
  "WAF":                   { icon: Shield,    color: "text-orange-500" },
  "Container / K8s":       { icon: Cpu,       color: "text-cyan-500" },
  "Windows / Sysmon":      { icon: Server,    color: "text-blue-500" },
  "Linux / Syslog":        { icon: Server,    color: "text-green-400" },
  "IAM / Identity":        { icon: Lock,      color: "text-violet-500" },
  "Vulnerability":         { icon: Bug,       color: "text-amber-600" },
  "OSQuery":               { icon: Search,    color: "text-teal-500" },
  "API Security":          { icon: Globe,     color: "text-sky-500" },
  "DLP":                   { icon: Shield,    color: "text-rose-500" },
  "NetFlow":               { icon: Network,   color: "text-indigo-400" },
  "CDN":                   { icon: Globe,     color: "text-muted-foreground" },
  "Audit":                 { icon: Layers,    color: "text-muted-foreground" },
  "Field Transform":       { icon: Activity,  color: "text-emerald-500" },
  "Risk Scoring":          { icon: BarChart3, color: "text-red-500" },
  "Sigma / ATT&CK":        { icon: FileCode,  color: "text-purple-500" },
  "Threat Actor":          { icon: Bug,       color: "text-red-600" },
  "Application":           { icon: Server,    color: "text-lime-400" },
  "cdn":                   { icon: Globe,     color: "text-muted-foreground" },
  "Session Analysis":      { icon: Activity,  color: "text-cyan-400" },
  "Sequence Detection":    { icon: Search,    color: "text-fuchsia-500" },
  "Multi-Field Analytics": { icon: BarChart3, color: "text-violet-400" },
  "Eval Expressions":      { icon: FileCode,  color: "text-lime-500" },
  "Tenant Management":     { icon: Layers,    color: "text-foreground/80" },
};

// ── severity coloring ──────────────────────────────────────────────────────

function severityClass(val: string): string {
  const v = String(val).toLowerCase();
  if (v === "critical" || v === "error")   return "text-red-400 bg-red-500/10 border border-red-500/20";
  if (v === "high" || v === "warn")        return "text-amber-400 bg-amber-500/10 border border-amber-500/20";
  if (v === "medium" || v === "info")      return "text-cyan-400 bg-cyan-500/10 border border-cyan-500/20";
  if (v === "low" || v === "informational") return "text-muted-foreground bg-muted/50 border border-border";
  if (v === "true" || v === "active" || v === "open") return "text-emerald-400 bg-emerald-500/10 border border-emerald-500/20";
  if (v === "false" || v === "inactive" || v === "closed") return "text-muted-foreground bg-muted/40 border border-border";
  return "";
}

const BADGE_COLS = new Set(["level", "severity", "status", "threatLevel", "criticality", "riskLevel", "isEnabled", "isActive"]);

function formatCellValue(col: string, val: any): { display: string; isBadge: boolean; badgeClass: string } {
  if (val === null || val === undefined) return { display: "—", isBadge: false, badgeClass: "" };
  if (typeof val === "object") {
    // Flat scalar maps — customFields (custom parser extractions), labels —
    // read better as k=v pairs than raw JSON; nested shapes keep the JSON form.
    const entries = Array.isArray(val) ? null : Object.entries(val as Record<string, unknown>);
    if (entries && entries.length > 0 && entries.every(([, v]) => v == null || typeof v !== "object")) {
      return { display: entries.map(([k, v]) => `${k}=${v ?? ""}`).join(" · ").substring(0, 180), isBadge: false, badgeClass: "" };
    }
    return { display: JSON.stringify(val).substring(0, 120), isBadge: false, badgeClass: "" };
  }
  const display = String(val).substring(0, 180);
  if (BADGE_COLS.has(col)) {
    return { display, isBadge: true, badgeClass: severityClass(display) };
  }
  return { display, isBadge: false, badgeClass: "" };
}

// ── Export: every row the query matched, not the one loaded page ───────────
//
// The results table DISPLAYS PAGE_SIZE (200) rows at a time — "Showing
// 1-200 of 5,000 results" — but a single /api/exql/execute response can hold
// far more than that: a plain query with no explicit head/limit/tail pipe
// falls back to parseExQL's `limit: 1000` default in server/exqlEngine.ts,
// so the server itself caps at 1,000 rows per call, not 200. The CSV/JSON
// export used to serialise only result.rows — whatever that single
// already-loaded response held (up to that server cap) — so a query
// matching thousands of rows silently wrote a truncated file with no
// warning. exportAll (below, inside the component) pages through
// /api/exql/execute the same way the Next button already does — a response
// at least PAGE_SIZE long means ask for another, starting from what is
// already loaded — up to EXPORT_MAX_ROWS, and reports the real count. This
// stays correct however large the server's real per-call cap is: every pipe
// shape's cap floor sits at or above PAGE_SIZE once a plain query falls back
// to the 1,000 default, so a response short of PAGE_SIZE is only ever the
// true last page.
const EXPORT_MAX_ROWS = 10_000;

function downloadBlob(content: string, filename: string, mime: string): void {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url; a.download = filename; a.click();
  URL.revokeObjectURL(url);
}

// ── Results table ───────────────────────────────────────────────────────────

const PAGE_SIZE = 200;
/** Columns shown before the "+N more" toggle. */
const COLUMN_PREVIEW = 14;

interface ResultsTableProps {
  result: ExQLResult;
  expandedRow: number | null;
  showAllColumns: boolean;
  offset: number;
  isPending: boolean;
  onToggleRow: (index: number) => void;
  onToggleColumns: () => void;
  onPrevPage: () => void;
  onNextPage: () => void;
}

// Typing in the controlled query Textarea re-rendered the whole results table
// (up to 200 rows × dozens of columns) on every keystroke. Memoized as a block
// — mirrors memo(LogResultsList) in log-search.tsx — so it only re-renders
// when the result, row expansion, column toggle, or pager state changes; every
// callback the parent passes is useCallback-stable.
const ResultsTable = React.memo(function ResultsTable({
  result,
  expandedRow,
  showAllColumns,
  offset,
  isPending,
  onToggleRow,
  onToggleColumns,
  onPrevPage,
  onNextPage,
}: ResultsTableProps) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-xs">
        <thead>
          <tr className="bg-muted/60 border-b border-border">
            <th className="text-left px-2 py-2 font-medium text-muted-foreground w-8">#</th>
            {(showAllColumns ? result.columns : result.columns.slice(0, COLUMN_PREVIEW)).map(col => (
              <th key={col} className="text-left px-2 py-2 font-medium text-muted-foreground whitespace-nowrap">
                {col}
              </th>
            ))}
            {result.columns.length > COLUMN_PREVIEW && (
              <th className="px-2 py-2 whitespace-nowrap">
                <button
                  type="button"
                  onClick={onToggleColumns}
                  aria-expanded={showAllColumns}
                  title={showAllColumns
                    ? "Show only the first columns"
                    : `Show the remaining ${result.columns.length - COLUMN_PREVIEW} columns`}
                  className="text-muted-foreground hover:text-cyan-400 underline decoration-dotted underline-offset-2 font-medium transition-colors"
                  data-testid="button-toggle-columns"
                >
                  {showAllColumns
                    ? "show fewer columns"
                    : `+${result.columns.length - COLUMN_PREVIEW} more`}
                </button>
              </th>
            )}
          </tr>
        </thead>
        <tbody>
          {result.rows.slice(0, 200).map((row, i) => (
            <React.Fragment key={i}>
              <tr
                className={`border-b border-border/50 cursor-pointer transition-colors ${
                  expandedRow === i
                    ? "bg-cyan-500/5 border-cyan-500/20"
                    : "hover:bg-muted/40"
                }`}
                onClick={() => onToggleRow(i)}
              >
                <td className="px-2 py-1.5 text-muted-foreground/70 font-mono w-8">
                  {expandedRow === i
                    ? <ChevronUp className="h-3 w-3 text-cyan-400" />
                    : <ChevronRight className="h-3 w-3" />
                  }
                </td>
                {(showAllColumns ? result.columns : result.columns.slice(0, COLUMN_PREVIEW)).map(col => {
                  const { display, isBadge, badgeClass } = formatCellValue(col, (row as any)[col]);
                  return (
                    <td key={col} className="px-2 py-1.5 font-mono whitespace-nowrap max-w-[220px] truncate">
                      {isBadge && badgeClass ? (
                        <span className={`px-1.5 py-0.5 rounded text-[10px] font-medium ${badgeClass}`}>{display}</span>
                      ) : (
                        <span className="text-foreground/80">{display}</span>
                      )}
                    </td>
                  );
                })}
              </tr>
              {expandedRow === i && (
                <tr key={`${i}-expand`} className="bg-muted/40 border-b border-cyan-500/20">
                  <td
                    colSpan={(showAllColumns ? result.columns.length : Math.min(result.columns.length, COLUMN_PREVIEW))
                      + (result.columns.length > COLUMN_PREVIEW ? 1 : 0) + 1}
                    className="px-4 py-3"
                  >
                    <div className="flex items-start justify-between mb-2">
                      <span className="text-xs text-cyan-400 font-medium">Row {i + 1} — Full Record</span>
                      <button
                        onClick={() => copyText(JSON.stringify(row, null, 2))}
                        className="text-muted-foreground hover:text-cyan-400 text-xs flex items-center gap-1"
                      >
                        <Copy className="h-3 w-3" /> Copy JSON
                      </button>
                    </div>
                    <pre className="text-xs font-mono text-sidebar-foreground/80 bg-sidebar rounded p-3 overflow-x-auto max-h-64 whitespace-pre-wrap">
                      {JSON.stringify(row, null, 2)}
                    </pre>
                  </td>
                </tr>
              )}
            </React.Fragment>
          ))}
        </tbody>
      </table>
      {result.rows.length === 0 && (
        <div className="py-12 text-center text-muted-foreground text-sm">
          No results matched your query.
        </div>
      )}
      {/* A lower-bound total under-reports, so gating the pager on it alone
          hides paging exactly when there is more to page through. */}
      {(result.totalCount > PAGE_SIZE
        || (result.plan?.totalCountIsLowerBound && result.rows.length >= PAGE_SIZE)) && (
        <div className="flex items-center justify-between text-xs text-muted-foreground py-3 px-4 border-t border-border/50">
          <span>
            Showing {offset + 1}–{Math.min(offset + result.rows.length, result.totalCount)} of {result.plan?.totalCountIsLowerBound ? "at least " : ""}{formatNumber(result.totalCount)} results
          </span>
          <div className="flex items-center gap-2">
            <button
              onClick={onPrevPage}
              disabled={offset === 0 || isPending}
              className="px-3 py-1 rounded border border-border hover:border-cyan-500 hover:text-cyan-400 disabled:opacity-30 disabled:cursor-not-allowed transition-colors"
            >← Prev</button>
            <span className="text-muted-foreground/70">Page {Math.floor(offset / PAGE_SIZE) + 1}</span>
            <button
              onClick={onNextPage}
              // With a lower-bound total, `offset + rows >= totalCount`
              // goes true while rows remain, disabling Next at a boundary
              // that isn't the end of the data. Fall back to the only
              // honest signal there: a full page means ask for another.
              disabled={isPending || (result.plan?.totalCountIsLowerBound
                ? result.rows.length < PAGE_SIZE
                : offset + result.rows.length >= result.totalCount)}
              className="px-3 py-1 rounded border border-border hover:border-cyan-500 hover:text-cyan-400 disabled:opacity-30 disabled:cursor-not-allowed transition-colors"
            >Next →</button>
          </div>
        </div>
      )}
    </div>
  );
});

// ── Main component ──────────────────────────────────────────────────────────

export default function ExQLExplorer() {
  const [query, setQuery] = useState("");
  const [result, setResult] = useState<ExQLResult | null>(null);
  const [history, setHistory] = useState<string[]>([]);
  const [showHelp, setShowHelp] = useState(false);
  const [expandedRow, setExpandedRow] = useState<number | null>(null);
  // The results table shows the first COLUMN_PREVIEW columns and summarised the
  // rest as "+N more". That read as a control but was an inert <th>: clicking it
  // did nothing, and the remaining fields were only reachable by expanding a row
  // to its raw JSON. Make it the toggle it looks like.
  const [showAllColumns, setShowAllColumns] = useState(false);
  const [activeCategory, setActiveCategory] = useState<string | null>(null);
  const [copiedQuery, setCopiedQuery] = useState<string | null>(null);
  const [offset, setOffset] = useState(0);
  const textareaRef = useRef<HTMLTextAreaElement>(null);
  const { toast } = useToast();

  // Deep link from the global search palette (⌘K): /exql?q=… pre-fills the
  // editor but deliberately does NOT execute — what the user typed into a
  // search box is rarely valid ExQL, and firing an invalid query at them on
  // arrival would just be an error toast. They finish the query and hit run.
  //
  // Keyed on the query string (not mount) so arriving here from THIS page —
  // where only the search part of the URL changes — still fills the editor.
  const searchString = useSearch();

  useEffect(() => {
    let q = "";
    try { q = new URLSearchParams(searchString).get("q") ?? ""; } catch { q = ""; }
    if (!q.trim()) return;
    setQuery(q);
    // Clearing the parameter re-runs this effect with an empty q, which returns
    // above — no loop.
    window.history.replaceState({}, "", window.location.pathname);
    setTimeout(() => textareaRef.current?.focus(), 50);
  }, [searchString]);

  const { data: syntax, isError: syntaxError } = useQuery<SyntaxHelp>({ queryKey: ["/api/exql/syntax"] });

  const categories = Array.from(
    new Set((syntax?.examples ?? []).map(e => e.category))
  );

  const executeMutation = useMutation({
    mutationFn: async ({ q, off }: { q: string; off: number }) =>
      apiJson<ExQLResult>("/api/exql/execute", "POST", { query: q, offset: off, boundedCount: true }),
    onSuccess: (data, { q }) => {
      // apiJson can resolve null (empty 2xx body) — don't clobber the last result
      if (!data) return;
      // The query these rows came from. Paging and export read THIS, not the
      // textarea, which may already hold edits the result never saw.
      ranQueryRef.current = q;
      setResult(data);
      setExpandedRow(null);
      if (data?.success && !history.includes(q)) {
        setHistory(prev => [q, ...prev].slice(0, 30));
      }
    },
    onError: (error: any) => {
      toast({ title: "Query Failed", description: error?.message || "Operation failed", variant: "destructive" });
    },
  });

  const handleExecute = () => {
    const q = query.trim();
    if (!q) return;
    setOffset(0);
    executeMutation.mutate({ q, off: 0 });
  };

  // The pagination and export handlers read the query that PRODUCED the
  // result through a ref — written only when a run succeeds — so their
  // identity doesn't change on a keystroke (the memoized ResultsTable keeps
  // skipping re-renders while the user types), and so page 2 and the CSV come
  // from the same query as page 1. They used to read the live textarea:
  // editing after a run made the next page, and the export, answer a
  // different query than the one on screen.
  const ranQueryRef = useRef("");

  const handleLoadMore = useCallback(() => {
    const q = ranQueryRef.current.trim();
    if (!q || !result) return;
    const newOffset = offset + PAGE_SIZE;
    setOffset(newOffset);
    executeMutation.mutate({ q, off: newOffset });
  }, [result, offset, executeMutation.mutate]);

  const [isExporting, setIsExporting] = useState(false);
  // Accumulate every row the query matched, starting from the page already
  // loaded, so a re-run of the query for export is never needed. Stops when a
  // page comes back short of a full PAGE_SIZE (the same "no more data" signal
  // the pager's own Next button relies on), when a page is empty, or at the
  // cap — matching the honest-partial-export pattern used for IOC/log exports
  // elsewhere in this app.
  const exportAll = useCallback(async (format: "csv" | "json") => {
    if (!result?.success || isExporting) return;
    setIsExporting(true);
    try {
      let rows = [...result.rows];
      let columns = result.columns;
      let off = offset + result.rows.length;
      let truncated = false;
      const wholeInOnePage = !!(result.aggregation || result.timechart);
      if (!wholeInOnePage && result.rows.length >= PAGE_SIZE) {
        while (rows.length < EXPORT_MAX_ROWS) {
          const page = await apiJson<ExQLResult>("/api/exql/execute", "POST", { query: ranQueryRef.current.trim(), offset: off, boundedCount: true });
          if (!page?.success || page.rows.length === 0) break;
          rows.push(...page.rows);
          columns = page.columns;
          if (page.rows.length < PAGE_SIZE) break;
          off += page.rows.length;
        }
        if (rows.length >= EXPORT_MAX_ROWS) { rows = rows.slice(0, EXPORT_MAX_ROWS); truncated = true; }
      }
      const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-");
      if (format === "csv") {
        downloadBlob(toCsv(columns, rows.map(row => columns.map(col => row[col]))), `exql-results-${stamp}.csv`, "text/csv");
      } else {
        downloadBlob(JSON.stringify(rows, null, 2), `exql-results-${stamp}.json`, "application/json");
      }
      toast({
        title: truncated ? "Export Truncated" : "Export Complete",
        description: truncated
          ? `Exported the first ${formatNumber(rows.length)} matching rows — the export ceiling. Narrow the query to export the rest.`
          : `Exported ${formatNumber(rows.length)} row${rows.length === 1 ? "" : "s"} to ${format.toUpperCase()}.`,
        variant: truncated ? "destructive" : undefined,
      });
    } catch (e: any) {
      toast({ title: "Export Failed", description: e?.message ?? String(e), variant: "destructive" });
    } finally {
      setIsExporting(false);
    }
  }, [result, offset, isExporting, toast]);

  const handlePrevPage = useCallback(() => {
    const q = ranQueryRef.current.trim();
    if (!q || offset === 0) return;
    const newOffset = Math.max(0, offset - PAGE_SIZE);
    setOffset(newOffset);
    executeMutation.mutate({ q, off: newOffset });
  }, [offset, executeMutation.mutate]);

  const toggleRow = useCallback((i: number) => {
    setExpandedRow(prev => (prev === i ? null : i));
  }, []);

  const toggleColumns = useCallback(() => {
    setShowAllColumns(v => !v);
  }, []);

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
      e.preventDefault();
      handleExecute();
    }
  };

  const loadQuery = (q: string) => {
    setQuery(q);
    setOffset(0);
    setTimeout(() => textareaRef.current?.focus(), 50);
  };

  const copyQuery = (q: string) => {
    copyText(q).then(ok => {
      if (!ok) return;
      setCopiedQuery(q);
      setTimeout(() => setCopiedQuery(null), 1500);
    });
  };

  // Group examples by category
  const examplesByCategory = (syntax?.examples ?? []).reduce<Record<string, SyntaxHelp["examples"]>>((acc, ex) => {
    (acc[ex.category] ||= []).push(ex);
    return acc;
  }, {});

  const filteredExamples = activeCategory ? (examplesByCategory[activeCategory] || []) : (syntax?.examples ?? []);

  return (
    <RoleGuard minimum="analyst" fallback="page">
      <div>
        <SIEMNavigation title="ExQL Query Explorer" />

        <PageContainer className="max-w-screen-2xl py-4 space-y-3">
          {syntaxError && (
            <div className="bg-red-900/20 border border-red-500/30 rounded-lg p-4 text-red-400">
              Failed to load query syntax data. Please refresh the page.
            </div>
          )}

          {/* ── Query Input ─────────────────────────────────────────────── */}
          <div className="bg-card border border-border rounded-lg p-4">
            <div className="flex items-start gap-3">
              <Terminal className="h-5 w-5 text-cyan-400 mt-2.5 shrink-0" />
              <div className="flex-1 space-y-2">
                <Textarea
                  ref={textareaRef}
                  value={query}
                  onChange={e => setQuery(e.target.value)}
                  onKeyDown={handleKeyDown}
                  placeholder="source=firewall action=block last 1h | count by sourceIp | head 20"
                  maxLength={EXQL_MAX_QUERY_CHARS}
                  className="font-mono text-sm min-h-[72px] resize-none border-border
                             focus:border-cyan-500/60 focus:ring-1 focus:ring-cyan-500/30 text-foreground
                             placeholder:text-muted-foreground/60"
                  rows={3}
                />
                <div className="flex items-center justify-between flex-wrap gap-2">
                  <div className="flex items-center gap-3 text-xs text-muted-foreground">
                    <kbd className="px-1.5 py-0.5 rounded bg-muted/60 text-muted-foreground font-mono text-[10px]">Ctrl+Enter</kbd>
                    <span>to run</span>
                    <span className="text-muted-foreground/70">•</span>
                    <button onClick={() => setShowHelp(!showHelp)} className="flex items-center gap-1 hover:text-cyan-400 transition-colors">
                      <HelpCircle className="h-3 w-3" />
                      {showHelp ? "Hide" : "Syntax"} help
                    </button>
                    {query && (
                      <>
                        <span className="text-muted-foreground/70">•</span>
                        <button onClick={() => setQuery("")} className="hover:text-red-400 transition-colors flex items-center gap-1">
                          <X className="h-3 w-3" /> Clear
                        </button>
                      </>
                    )}
                    {query.length > 7000 && (
                      <span className={query.length >= 8000 ? "text-red-400 font-medium" : "text-amber-400"}>
                        {query.length}/8000 chars
                      </span>
                    )}
                  </div>
                  <div className="flex items-center gap-2">
                    {result?.success && (
                      <>
                        <Button size="sm" variant="ghost" className="h-7 text-xs text-muted-foreground hover:text-cyan-400" disabled={isExporting}
                          onClick={() => void exportAll("csv")} data-testid="button-export-exql-csv">
                          {isExporting ? <Loader2 className="h-3.5 w-3.5 mr-1 animate-spin" /> : <Download className="h-3.5 w-3.5 mr-1" />} CSV
                        </Button>
                        <Button size="sm" variant="ghost" className="h-7 text-xs text-muted-foreground hover:text-cyan-400" disabled={isExporting}
                          onClick={() => void exportAll("json")} data-testid="button-export-exql-json">
                          {isExporting ? <Loader2 className="h-3.5 w-3.5 mr-1 animate-spin" /> : <Download className="h-3.5 w-3.5 mr-1" />} JSON
                        </Button>
                      </>
                    )}
                    <Button
                      onClick={handleExecute}
                      disabled={executeMutation.isPending || !query.trim()}
                      size="sm"
                      className="bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-400 border border-cyan-500/30
                                 hover:border-cyan-400/50 disabled:opacity-40 h-8"
                    >
                      {executeMutation.isPending
                        ? <><Loader2 className="h-3.5 w-3.5 animate-spin mr-1.5" />Running…</>
                        : <><Play className="h-3.5 w-3.5 mr-1.5" />Run Query</>
                      }
                    </Button>
                  </div>
                </div>
              </div>
            </div>
          </div>

          {/* ── Syntax Help ─────────────────────────────────────────────── */}
          {showHelp && syntax && (
            <div className="bg-card border border-border rounded-lg p-4 space-y-4">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-semibold text-foreground flex items-center gap-2">
                  <BookOpen className="h-4 w-4 text-cyan-400" /> ExQL Syntax Reference v{syntax.version}
                </h3>
                <Button variant="ghost" size="sm" className="h-6 w-6 p-0 text-muted-foreground hover:text-foreground/80"
                  aria-label="Close syntax reference"
                  onClick={() => setShowHelp(false)}><X className="h-3.5 w-3.5" /></Button>
              </div>

              <Tabs defaultValue="shortcuts">
                <TabsList className="bg-muted border border-border h-8">
                  {["shortcuts", "pipes", "sources", "operators"].map(t => (
                    <TabsTrigger key={t} value={t}
                      className="text-xs capitalize text-muted-foreground data-[state=active]:bg-cyan-500/20 data-[state=active]:text-cyan-400 h-7">
                      {t}
                    </TabsTrigger>
                  ))}
                </TabsList>

                <TabsContent value="shortcuts" className="mt-3 grid grid-cols-1 md:grid-cols-2 gap-1.5">
                  {(syntax.shortcuts ?? []).map(s => (
                    <div key={s.shortcut} className="flex gap-2 text-xs">
                      <code className="font-mono text-cyan-400 shrink-0 min-w-[160px]">{s.shortcut}</code>
                      <span className="text-muted-foreground">{s.description}</span>
                    </div>
                  ))}
                </TabsContent>

                <TabsContent value="pipes" className="mt-3 space-y-1.5">
                  {(syntax.pipes ?? []).map(p => (
                    <div key={p.name} className="flex gap-3 text-xs">
                      <code className="font-mono text-emerald-400 shrink-0 w-[280px]">{p.syntax}</code>
                      <span className="text-muted-foreground">— {p.description}</span>
                    </div>
                  ))}
                </TabsContent>

                <TabsContent value="sources" className="mt-3 grid grid-cols-1 md:grid-cols-2 gap-1.5">
                  {(syntax.sources ?? []).map(s => (
                    <div key={s.source} className="flex gap-2 text-xs">
                      <code className="font-mono text-violet-400 shrink-0 min-w-[140px]">{s.source}</code>
                      <span className="text-muted-foreground">{s.description}</span>
                    </div>
                  ))}
                </TabsContent>

                <TabsContent value="operators" className="mt-3 space-y-1.5">
                  {(syntax.operators ?? []).map(o => (
                    <div key={o.op} className="flex gap-2 text-xs">
                      <code className="font-mono text-amber-400 shrink-0 min-w-[120px]">{o.op}</code>
                      <span className="text-muted-foreground">— {o.description}</span>
                    </div>
                  ))}
                </TabsContent>
              </Tabs>
            </div>
          )}

          {/* ── Query Templates ──────────────────────────────────────────── */}
          <div className="bg-card border border-border rounded-lg p-4 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-foreground/80 flex items-center gap-2">
                <Zap className="h-4 w-4 text-amber-400" /> Query Templates
              </h3>
              <div className="flex gap-1.5 flex-wrap">
                <button
                  onClick={() => setActiveCategory(null)}
                  className={`px-2 py-0.5 rounded text-[10px] transition-colors ${
                    activeCategory === null
                      ? "bg-muted text-foreground"
                      : "text-muted-foreground hover:text-foreground/80"
                  }`}
                >All</button>
                {categories.map(cat => {
                  const meta = CATEGORY_META[cat];
                  const Icon = meta?.icon ?? Filter;
                  return (
                    <button
                      key={cat}
                      onClick={() => setActiveCategory(activeCategory === cat ? null : cat)}
                      className={`flex items-center gap-1 px-2 py-0.5 rounded text-[10px] transition-colors ${
                        activeCategory === cat
                          ? "bg-muted text-foreground"
                          : "text-muted-foreground hover:text-foreground/80"
                      }`}
                    >
                      <Icon className={`h-3 w-3 ${meta?.color ?? "text-muted-foreground"}`} />
                      {cat}
                    </button>
                  );
                })}
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-2 max-h-52 overflow-y-auto pr-1">
              {filteredExamples.map((ex, i) => {
                const meta = CATEGORY_META[ex.category];
                const Icon = meta?.icon ?? Filter;
                return (
                  <button
                    key={ex.query}
                    onClick={() => loadQuery(ex.query)}
                    className="text-left p-2.5 rounded border border-border hover:border-cyan-500/30
                               hover:bg-cyan-500/5 transition-all group"
                  >
                    <div className="flex items-start justify-between gap-2 mb-1">
                      <div className={`flex items-center gap-1 text-[10px] ${meta?.color ?? "text-muted-foreground"}`}>
                        <Icon className="h-3 w-3 shrink-0" /> {ex.category}
                      </div>
                      <button
                        onClick={e => { e.stopPropagation(); copyQuery(ex.query); }}
                        className="opacity-0 group-hover:opacity-100 transition-opacity text-muted-foreground hover:text-cyan-400"
                        title="Copy query"
                      >
                        {copiedQuery === ex.query ? <ChevronDown className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
                      </button>
                    </div>
                    <code className="text-[11px] font-mono text-cyan-300 block truncate">{ex.query}</code>
                    <p className="text-[10px] text-muted-foreground mt-0.5 leading-tight">{ex.description}</p>
                  </button>
                );
              })}
            </div>
          </div>

          {/* ── Results ─────────────────────────────────────────────────── */}
          {result && (
            <div className="bg-card border border-border rounded-lg overflow-hidden">
              {/* Result header */}
              <div className="flex items-center justify-between px-4 py-2.5 border-b border-border">
                <div className="flex items-center gap-3">
                  {result.success ? (
                    <>
                      <Zap className="h-4 w-4 text-cyan-400" />
                      <span
                        className="text-sm font-medium text-foreground"
                        title={result.plan?.totalCountIsLowerBound ? result.plan.reason : undefined}
                      >
                        {result.plan?.totalCountIsLowerBound && "at least "}
                        {formatNumber((result.totalCount ?? 0))} results
                      </span>
                      {result.plan?.totalCountIsLowerBound && (
                        <span
                          className="text-xs text-amber-400"
                          title={result.plan.reason}
                          data-testid="total-lower-bound"
                        >
                          (lower bound — {result.plan.incomplete
                            ? "the historical tier returned a full page and was filtered in memory"
                            : "the historical tier's count was bounded; an export computes it exactly"})
                        </span>
                      )}
                      {result.rows.length < result.totalCount && (
                        <span className="text-xs text-muted-foreground">
                          (showing {formatNumber(result.rows.length)})
                        </span>
                      )}
                    </>
                  ) : (
                    <>
                      <AlertTriangle className="h-4 w-4 text-red-400" />
                      <span className="text-sm font-medium text-red-400">Query Error</span>
                    </>
                  )}
                </div>
                <div className="flex items-center gap-3 text-xs text-muted-foreground">
                  <Clock className="h-3 w-3" />
                  <span>{result.executionMs ?? 0}ms</span>
                  {(result.columns ?? []).length > 0 && (
                    <span className="text-muted-foreground/70">• {(result.columns ?? []).length} col{(result.columns ?? []).length !== 1 ? "s" : ""}</span>
                  )}
                </div>
              </div>

              {/* The same multi-tier receipt Log Search shows (EXSIEM-109-011):
                  partial answers and tiers that did not answer, not only the
                  lower-bound total above. */}
              {result.success && result.plan?.tiers && (
                <SearchCompletenessReceipt className="mx-4 mt-4" completeness={searchCompleteness({ ...result.plan, tiers: result.plan.tiers, reason: result.plan.reason ?? "" })} />
              )}
              {(result.warnings ?? []).length > 0 && (
                /* Engine advisories must be as visible as the rows: an unknown
                   where-field fails closed, so without this banner the analyst
                   reads "0 results" as a clean hunt instead of a typo. */
                <div className="px-4 pt-4 space-y-1.5" data-testid="exql-warnings">
                  {(result.warnings ?? []).map((w, i) => (
                    <div key={i} className="bg-amber-500/10 border border-amber-500/25 rounded p-2.5 text-xs text-amber-300 flex gap-2">
                      <span aria-hidden className="shrink-0">⚠</span>
                      <span>{w}</span>
                    </div>
                  ))}
                </div>
              )}
              {result.error ? (
                <div className="p-4">
                  <div className="bg-red-500/10 border border-red-500/20 rounded p-3 text-sm font-mono text-red-300">
                    {result.error}
                  </div>
                </div>
              ) : result.aggregation ? (
                /* ── Aggregation bar chart ── */
                <div className="p-4 space-y-2">
                  <p className="text-xs text-muted-foreground mb-3">
                    Grouped by <span className="text-cyan-400 font-mono">{result.aggregation.groupBy}</span>
                    {" · "}{Object.keys(result.aggregation.values).length} groups
                  </p>
                  <div className="space-y-1.5 max-h-96 overflow-y-auto">
                    {(() => {
                      const aggVals = Object.values(result.aggregation!.values);
                      const maxCount = aggVals.length > 0 ? Math.max(...aggVals) : 1;
                      return Object.entries(result.aggregation!.values).map(([key, count], i) => {
                      const pct = maxCount > 0 ? (count / maxCount) * 100 : 0;
                      const COLORS = [
                        "bg-cyan-500", "bg-blue-500", "bg-violet-500", "bg-amber-500",
                        "bg-emerald-500", "bg-rose-500", "bg-orange-500", "bg-teal-500",
                      ];
                      const bar = COLORS[i % COLORS.length];
                      return (
                        <div key={key} className="flex items-center gap-3 text-xs">
                          <span className="w-44 truncate font-mono text-foreground/80 shrink-0">{key || "(empty)"}</span>
                          <div className="flex-1 bg-muted rounded h-5 overflow-hidden">
                            <div className={`h-full ${bar} rounded opacity-70`} style={{ width: `${pct}%` }} />
                          </div>
                          <span className="w-16 text-right font-mono text-muted-foreground shrink-0">{formatNumber(count)}</span>
                          <span className="w-10 text-right text-muted-foreground/70 shrink-0 text-[10px]">{pct.toFixed(1)}%</span>
                        </div>
                      );
                    });
                    })()}
                  </div>
                </div>
              ) : (
                /* ── Table results (memoized — see ResultsTable) ── */
                <ResultsTable
                  result={result}
                  expandedRow={expandedRow}
                  showAllColumns={showAllColumns}
                  offset={offset}
                  isPending={executeMutation.isPending}
                  onToggleRow={toggleRow}
                  onToggleColumns={toggleColumns}
                  onPrevPage={handlePrevPage}
                  onNextPage={handleLoadMore}
                />
              )}
            </div>
          )}

          {/* ── Bottom tabs: History & Bookmarks ────────────────────────── */}
          {history.length > 0 && (
            <div className="bg-card border border-border rounded-lg p-4">
              <div className="flex items-center gap-2 mb-3">
                <Clock className="h-4 w-4 text-muted-foreground" />
                <span className="text-sm font-medium text-foreground/80">Recent Queries</span>
                <span className="text-xs text-muted-foreground/70">({history.length})</span>
                <button
                  onClick={() => setHistory([])}
                  className="ml-auto text-xs text-muted-foreground/70 hover:text-red-400 transition-colors"
                >Clear</button>
              </div>
              <div className="space-y-1 max-h-48 overflow-y-auto">
                {history.map((h, i) => (
                  <div key={`${i}-${h.slice(0, 30)}`} className="flex items-center gap-2 group">
                    <button
                      onClick={() => { setOffset(0); setQuery(h); executeMutation.mutate({ q: h, off: 0 }); }}
                      className="flex-1 text-left py-1 px-2 rounded text-xs font-mono hover:bg-muted/40
                                 flex items-center gap-2 text-muted-foreground hover:text-cyan-300 transition-colors"
                    >
                      <ChevronRight className="h-3 w-3 text-cyan-600 shrink-0" />
                      <span className="truncate">{h}</span>
                    </button>
                    <button
                      onClick={() => copyQuery(h)}
                      className="opacity-0 group-hover:opacity-100 p-1 text-muted-foreground hover:text-cyan-400 transition-all"
                      title="Copy"
                    >
                      {copiedQuery === h ? <Zap className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
                    </button>
                    <button
                      onClick={() => loadQuery(h)}
                      className="opacity-0 group-hover:opacity-100 p-1 text-muted-foreground hover:text-amber-400 transition-all"
                      title="Load without running"
                    >
                      <Bookmark className="h-3 w-3" />
                    </button>
                  </div>
                ))}
              </div>
            </div>
          )}

        </PageContainer>
      </div>
    </RoleGuard>
  );
}
