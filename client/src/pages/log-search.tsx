import { memo, useState, useEffect, useCallback, useMemo, useRef } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { retainedPayload } from "@/lib/retainedPayload";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { Textarea } from "@/components/ui/textarea";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { useToast } from "@/hooks/use-toast";
import { ToastAction } from "@/components/ui/toast";
import { useAuth } from "@/hooks/useAuth";
import { evidenceFromLog, caseEvidenceUrl, myOpenCasesUrl } from "@/lib/caseEvidenceFromLog";
import { decodeQueueState, encodeQueueState, syncQueueUrl, LOG_SEARCH_SPEC } from "@/lib/queueUrlState";
import { copyText } from "@/lib/copyText";
import { useRole } from "@/hooks/useRole";
import { useAiSearchAvailable } from "@/hooks/useAiSearchAvailable";
import { getSearchSuggestions, applySearchSuggestion, type SearchSuggestion } from "@/lib/searchSuggestions";
import { valueContextAt, seenNameSuggestions, nameToken, type ValueContext } from "@/lib/searchSuggestions";
import { useSeenNames } from "@/hooks/useSeenNames";
import { SeenNameInput } from "@/components/SeenNameInput";
import { aiAvailabilityTenantHint } from "@/lib/aiSearchTenantScope";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { apiJson, apiRequest, getSelectedTenant } from "@/lib/queryClient";
import { ArchivedEvidence, type Evidence } from "@/components/ArchivedEvidence";
import { ResultTable } from "@/components/ResultTable";
import { resultShape, cellText, columnLabel, queryAggregates } from "@/lib/resultShape";
import { queryStatesWindow, quickFiltersApply, outcomeClause, RECENT_LOGS_QUERY, EXACT_TEMPLATES, type OutcomeChoice } from "@/lib/searchFormState";
import { localInputToIso, isoToLocalInput } from "@/lib/dates";
import { EXQL_MAX_QUERY_CHARS } from "@shared/exqlLimits";
import { presetRangeOf } from "@/lib/exqlWindow";
import { Search, ArrowLeft, Database, Clock, AlertTriangle, Filter, Download, Loader2, Brain, Shield, Eye, FileText, ExternalLink, Plus, Link2, Trash2, Sparkles, Building2, Globe, Paperclip } from "lucide-react";
import { Link, useLocation, useSearch } from "wouter";
import SIEMNavigation from "@/components/SIEMNavigation";
import { SearchFacetsPanel, type SearchFacetsData } from "@/components/SearchFacets";
import { SearchCompletenessReceipt, countWithBound } from "@/components/SearchCompleteness";
import { totalCanBeCompleted, totalRequestBody, withTotalReply } from "@/lib/pendingTotal";
import { formIsFolded, filterSummary, entriesViewFrom, ENTRIES_VIEW_KEY, type FormChoice, type EntriesView } from "@/lib/logSearchLayout";
import { LogEventsTable } from "@/components/LogEventsTable";
import type { SearchCompleteness } from "@shared/searchCompleteness";
import { SweepTenantPicker, SweepNotSearchedPanel, sweepLimitOf } from "@/components/SweepTenantPicker";
import { mergeSweepResults, notSearchedLabel, type SweepCapacity } from "@shared/sweep";
import { LogFieldTable } from "@/components/LogFieldTable";
import { AddToNotebookDialog } from "@/components/notebooks/AddToNotebookDialog";
import { PageContainer } from "@/components/layout/PageContainer";
import { formatDateTime, formatNumber } from "@/lib/clock";
import { useAggregatedView } from "@/lib/tenantScope";

interface LogEntry {
  id: string;
  timestamp: string;
  source: string;
  level: string;
  message: string;
  sourceIp?: string;
  destinationIp?: string;
  port?: number;
  protocol?: string;
  action?: string;
  user?: string;
  category: string;
  threatScore?: number;
  iocs?: string[];
  tenantId: string;
  offenseId?: string;
  offenseTitle?: string;
  offenseSeverity?: string;
  offenseStatus?: string;
  /** Original device payload. `raw` is the verbatim line as received — every
   *  other field on this row is a parser DERIVATION of it, so this is the only
   *  thing an analyst can treat as evidence. The API has always returned it;
   *  no page rendered it until now. */
  rawPayload?: { raw?: string; parserUsed?: string; [k: string]: unknown } | null;
  /** `false` on an archive row whose payload columns were not read for this result. */
  payloadFetched?: boolean;
  storageTier?: string;
  sourceAgentType?: string | null;
  normalizedPayload?: Record<string, unknown> | null;
}

interface OffenseInfo {
  id: string;
  title: string;
  description: string;
  severity: string;
  status: string;
  category: string;
  riskScore: number;
  logCount: number;
  artifactCount: number;
  assignedTo?: string;
  createdAt: string;
  lastUpdated: string;
}

interface TenantHitCount {
  tenantId: string;
  tenantName: string;
  count: number;
  error?: string | null;
  /**
   * "not-searched": the sweep's time budget ran out before this tenant's leg
   * started or finished — no result, never a zero (shared/sweep.ts).
   */
  status?: "searched" | "error" | "not-searched";
  notSearchedReason?: string | null;
  /**
   * The canonical per-tenant receipt (H-101-01): preserved so an analyst can
   * tell WHICH tenant's count came from a direct query vs. evidence-store
   * fallback vs. an unverified aggregate zero, instead of one blanket
   * sweep-wide verdict that silently covered for all of them.
   */
  exqlQuery?: string;
  queryOrigin?: string | null;
  reliability?: "direct" | "fallback" | "unverified-zero" | null;
  hotStoreFallback?: boolean;
  fallbackReason?: "indexing-lag" | "query-rewrite" | null;
  aggregateFallbackEvidence?: { total: number; rows: LogEntry[] };
  /** This tenant's multi-tier receipt (EXSIEM-109-011). */
  /** The window the executed query covered, as the server parsed it. */
  window?: { since: string; until: string | null } | null;
  completeness?: SearchCompleteness | null;
}

interface SearchResult {
  logs: LogEntry[];
  totalCount: number;
  /** Multi-tenant sweep response: one query fanned out across a tenant set. */
  sweep?: boolean;
  tenantCounts?: TenantHitCount[];
  /** The tenants this sweep did not search (time budget) — "Search the remaining N" runs exactly these. */
  notSearchedTenants?: Array<{ tenantId: string; tenantName: string; reason: string }>;
  /** How the sweep ran: its tenant limit, legs at once, time budget. */
  sweepRun?: { tenants: number; limit: number; concurrency: number; peakInFlight: number; timeBudgetMs: number; budgetReached: boolean };
  aiSummary: string;
  /** Who / where / when / what, counted from the returned rows (server/searchFacets.ts). */
  facets?: SearchFacetsData | null;
  threatAnalysis: {
    riskLevel: string;
    suspiciousActivities: string[];
    recommendations: string[];
    /** R06: the events the Risk Level was decided from (level error, severity critical or threat score ≥ 7). */
    highSeverityEvents?: number;
    elevatedEvents?: number;
  };
  executionTime: number;
  query: string;
  /** How the query was resolved: typed ExQL, AI-translated, or a learned cache hit. */
  queryOrigin?: "heuristic" | "ai" | "learned-cache";
  naturalLanguage?: boolean;
  /**
   * Why natural-language input ran through the built-in translator rather
   * than a model (null when a model answered or the input was ExQL):
   * "model-unavailable" — no model answered (none configured, over budget,
   * provider error, empty completion); "model-rejected" — the model answered
   * and the server refused its query (invalid after one correction; it
   * misread the question — dropped a value the analyst named, inverted an
   * exclusion, ANDed an "or" list, changed the window; or the engine refused
   * to run it); "deterministic-mode" — the Search tab's own promise never to
   * call a model.
   */
  aiFallbackReason?: "model-unavailable" | "model-rejected" | "deterministic-mode" | null;
  /** What was wrong with the model's answer, one sentence each, when it was rejected. */
  aiRejectedBecause?: string[];
  /** True when the AI's first attempt was invalid and it self-corrected. */
  aiCorrected?: boolean;
  /** Non-fatal warnings (unknown command / field the engine ignored). */
  warnings?: string[];
  /**
   * True when these rows came from the tenant-scoped relational evidence store
   * rather than from the executed query. The server has served this as a marked
   * fallback since B50-UI-002; this page ignored the flag, so the rows arrived
   * looking exactly like query results, with the discrepancy explained only by
   * an amber sentence in a generic warnings list. A first-run engineer read
   * "returned 0" and a Total Logs of 3 on one screen with nothing tying them
   * together.
   */
  hotStoreFallback?: boolean;
  /**
   * Which fault the fallback covered for. Different remedies, so they are never
   * rendered as one another: "indexing-lag" — the events are not searchable yet,
   * retry works; "query-rewrite" — they ARE searchable and the executed query
   * missed them, so only changing the query helps.
   */
  fallbackReason?: "indexing-lag" | "query-rewrite" | null;
  /**
   * Machine-readable trustworthiness of this answer (V72-AI-001):
   * "direct" — the executed query's own results; "fallback" — rows replaced by
   * evidence-store matches; "unverified-zero" — an AGGREGATE query returned 0
   * while matching raw evidence exists: a query fault, never a low-risk
   * conclusion. "partial" (sweep only, M-102-04) — at least one tenant leg
   * never ran at all (it threw), ranked above every other state: a tenant
   * that was never searched is a worse guarantee than one whose result needs
   * scrutiny. This page must render unverified-zero and partial as loudly as
   * an error.
   */
  reliability?: "direct" | "fallback" | "unverified-zero" | "partial";
  /** The matching raw evidence behind an unverified-zero aggregate. */
  aggregateFallbackEvidence?: { total: number; rows: LogEntry[] };
  /**
   * EXSIEM-110-R03: a typed query's zero stands. When events merely mention its
   * terms as text, the server counts them here instead of showing them; the
   * analyst may broaden deliberately (re-run with broadenToRawEvidence).
   */
  broadenAvailable?: { total: number; terms: string[]; reason: "indexing-lag" | "query-rewrite" | null } | null;
  /**
   * The multi-tier receipt (EXSIEM-109-011, shared/searchCompleteness.ts): whether
   * the answer is partial (a tier failed or was not read, rows could not be
   * evaluated), whether totalCount is a floor, and which tiers did not answer.
   * This page used to print a plain "Total Logs" over all of it.
   */
  window?: { since: string; until: string | null } | null;
  completeness?: SearchCompleteness | null;
}

interface LearnedSearch {
  id: string;
  naturalQuery: string;
  exql: string;
  uses: number;
  rowCount: number;
  createdAt: string;
  lastUsedAt: string;
}

/** The fields a search is actually sent with — what POST /api/logs/ai-search receives. */
interface SearchRunFields {
  query: string;
  timeRange: string;
  startDate?: string;
  endDate?: string;
  logLevel: string;
  category?: string;
  source?: string;
  scopeAll?: boolean;
  tenantIds?: string[];
  /**
   * H-102-02 (Differential Hotfix Assessment, 2026-10-01): the Search tab's
   * "exact ExQL, never a model" promise was only ever true by accident — the
   * server decided AI-vs-not from looksLikeExQL(query) alone, so prose typed
   * into that tab still reached generateExQL() whenever a model was
   * configured. 'deterministic' tells the server to refuse the AI branch
   * outright for this request, whatever the query text looks like.
   */
  executionMode: "deterministic" | "interpreted";
  /** EXSIEM-110-R03: the analyst chose to see text-only evidence for a typed query's exact zero. */
  broadenToRawEvidence?: boolean;
}

/**
 * The run's receipt, as LOG_SEARCH_SPEC's query-string shape (CC-05/M-101-05,
 * Hotfix Bug Assessment 2026-10-01) — a pure, module-level transform (not a
 * component closure) so every search-triggering control can call it with
 * whatever fields it actually sent, including controls that read current
 * case/mode via refs rather than render-time state to keep a stable
 * callback identity.
 */
function searchRunToQueueState(fields: SearchRunFields, caseId: string, mode: string) {
  const tenantIds = fields.tenantIds ?? [];
  return {
    q: fields.query,
    range: fields.timeRange,
    from: fields.timeRange === "custom" ? (fields.startDate ?? "") : "",
    to: fields.timeRange === "custom" ? (fields.endDate ?? "") : "",
    case: caseId,
    mode,
    level: fields.logLevel ?? "",
    category: fields.category ?? "",
    source: fields.source ?? "",
    scope: fields.scopeAll ? "all" : tenantIds.length > 0 ? "custom" : "current",
    tenants: tenantIds.join(","),
  };
}

const querySuggestions = [
  { category: "Authentication", queries: [
    "Show me failed login attempts",
    "Find brute force attacks",
    "Show account lockouts",
    "Find password reset events"
  ]},
  { category: "Network", queries: [
    "Show suspicious network traffic",
    "Find port scanning activity",
    "Show lateral movement attempts",
    "Find data exfiltration events"
  ]},
  { category: "Malware", queries: [
    "Show malware detections",
    "Find ransomware activity",
    "Show endpoint threats",
    "Find suspicious file executions"
  ]},
  { category: "Web Security", queries: [
    "Show SQL injection attempts",
    "Find XSS attacks",
    "Show web application attacks",
    "Find API abuse events"
  ]},
  { category: "Compliance", queries: [
    "Show privileged access events",
    "Find policy violations",
    "Show data access audit logs",
    "Find configuration changes"
  ]}
];

const getLogLevelColor = (level: string | null | undefined) => {
  switch ((level ?? '').toLowerCase()) {
    case "error": return "text-red-600";
    case "warn": return "text-yellow-600";
    case "info": return "text-blue-600";
    case "debug": return "text-muted-foreground";
    default: return "text-foreground/80";
  }
};

/**
 * The run shortcut, named for the keyboard in front of the analyst. Both
 * textareas accept Ctrl+Enter AND ⌘+Enter; the hint used to say ⌘+Enter to
 * everyone while only metaKey was wired, so Ctrl+Enter did nothing on Windows
 * and Linux.
 */
const RUN_KEY_HINT = typeof navigator !== "undefined" && /Mac|iPhone|iPad|iPod/.test(navigator.platform || navigator.userAgent || "")
  ? "⌘+Enter"
  : "Ctrl+Enter";

const formatTimestamp = (timestamp: string) => formatDateTime(timestamp);

interface LogResultsListProps {
  logs: LogEntry[];
  onSelectLog: (log: LogEntry) => void;
  onViewOffense: (offenseId: string) => void;
  onCreateOffense: (log: LogEntry) => void;
  /** Render the verbatim device line instead of the parser's summary. */
  showRaw: boolean;
  /** Narrow the current search to one field value, from the row's field table. */
  onPivot?: (fragment: string, label: string) => void;
  /** Cross-tenant results (sweep / all-tenants view): label every row with its tenant. */
  showTenant?: boolean;
  tenantNames?: Map<string, string>;
  /** An archived row's documents arrived: the page puts them on the row. */
  onEvidenceLoaded?: (logId: string, evidence: Evidence) => void;
}

// The result cards (up to 200, each fairly heavy) are memoized as a block so
// typing in the search box doesn't re-reconcile every card on each keystroke.
const LogResultsList = memo(function LogResultsList({ logs, onSelectLog, onViewOffense, onCreateOffense, showRaw, onPivot, showTenant, tenantNames, onEvidenceLoaded }: LogResultsListProps) {
  return (
    <div className="space-y-4">
      {logs.map((log) => (
        <div
          key={log.id}
          className="border rounded-lg p-4 hover:bg-muted/50 transition-colors cursor-pointer group"
          onClick={() => onSelectLog(log)}
        >
          <div className="flex items-start justify-between mb-2">
            <div className="flex items-center gap-3">
              {showTenant && log.tenantId && (
                <Badge
                  variant="outline"
                  className="text-blue-600 dark:text-blue-400 border-blue-600/40"
                  data-testid={`badge-tenant-${log.id}`}
                >
                  <Building2 className="h-3 w-3 mr-1" />
                  {tenantNames?.get(log.tenantId) ?? log.tenantId.slice(0, 8)}
                </Badge>
              )}
              {/* V75-EXQL-003: a `table`/`fields` projection can legitimately omit
                  level and category. Defaulting a MISSING level to 'info' told an
                  analyst that twelve error-level SSH failures were informational.
                  An absent field is unknown — render it as such, never as a value. */}
              {log.level ? (
                <Badge variant="outline" className={getLogLevelColor(log.level)}>
                  {String(log.level).toUpperCase()}
                </Badge>
              ) : (
                <Badge variant="outline" className="text-muted-foreground border-muted-foreground/40" title="Not selected by this query's projection">
                  — not selected
                </Badge>
              )}
              {log.category && <Badge variant="secondary">{log.category}</Badge>}
              {/* Log source TYPE — the vendor parser that recognized this event
                  (iptables, dovecot, sophos-central…), falling back to the
                  transport. Was buried in the detail dialog only; an analyst
                  should tell a firewall line from a mail line at a glance. */}
              <Badge variant="outline" className="text-amber-600 dark:text-amber-400 border-amber-600/40" data-testid={`badge-source-type-${log.id}`}>
                {String(log.rawPayload?.parserUsed ?? log.sourceAgentType ?? "raw")}
              </Badge>
              {log.offenseId && (
                <Badge variant="destructive" className="text-xs">
                  <AlertTriangle className="h-3 w-3 mr-1" />
                  Offense: {log.offenseTitle}
                </Badge>
              )}
              <span className="text-sm text-muted-foreground">
                {formatTimestamp(log.timestamp)}
              </span>
              <div className="opacity-0 group-hover:opacity-100 transition-opacity">
                <Eye className="h-4 w-4 text-blue-500" />
              </div>
            </div>

            {log.threatScore && (
              <Badge
                variant="outline"
                className={log.threatScore > 70 ? "text-red-600" : log.threatScore > 40 ? "text-yellow-600" : "text-green-600"}
              >
                Threat: {log.threatScore}%
              </Badge>
            )}
          </div>

          <div className="space-y-2">
            {/* Raw mode shows the verbatim device line. Rows whose raw payload
                was stripped (pre-fix warm-tier data, or installs running
                EXSIEM_WARM_KEEP_RAW=false) have no original to show, so say so
                rather than silently falling back to the summary and letting an
                analyst read a parser derivation as if it were evidence. */}
            {/* The parsed summary is the headline; the VERBATIM DEVICE LINE sits
                under it. It used to be hidden behind the Parsed/Raw toggle, so
                the default view showed a parser DERIVATION and the evidence
                itself took a click to reach — on every row, for every search.
                Both are present now; the toggle only decides which one leads. */}
            <p className="text-sm font-mono bg-muted p-2 rounded" data-testid={`text-message-${log.id}`}>
              {log.message}
            </p>
            {(() => {
              // What was retained decides what this says — lib/retainedPayload.ts. A
              // structured event (JSON the sender posted) has no verbatim line, and
              // used to be told it had no payload at all.
              const kept = retainedPayload(log.rawPayload);
              if (kept.kind === "line") return (
                <details open={showRaw} className="group/raw">
                  <summary className="cursor-pointer text-xs text-muted-foreground hover:text-foreground select-none">
                    Raw log line ({kept.text.length} chars) — the verbatim event, not the parser's reading of it
                  </summary>
                  <pre
                    className="mt-1 text-xs font-mono bg-sidebar text-sidebar-foreground p-2 rounded whitespace-pre-wrap break-all max-h-72 overflow-auto"
                    data-testid={`text-raw-${log.id}`}
                  >
                    {kept.text}
                  </pre>
                </details>
              );
              if (kept.kind === "structured") return (
                <details open={showRaw} className="group/raw">
                  <summary className="cursor-pointer text-xs text-muted-foreground hover:text-foreground select-none">
                    Retained input ({kept.fields} {kept.fields === 1 ? "field" : "fields"}) — the structured event as it was submitted, shown as JSON; there is no verbatim line for it
                  </summary>
                  <pre
                    className="mt-1 text-xs font-mono bg-sidebar text-sidebar-foreground p-2 rounded whitespace-pre-wrap break-all max-h-72 overflow-auto"
                    data-testid={`text-structured-${log.id}`}
                  >
                    {kept.json}
                  </pre>
                </details>
              );
              // Not read is not "not retained": an archive row arrives without its payload.
              if (log.payloadFetched === false) return <ArchivedEvidence id={log.id} timestamp={log.timestamp} tier={log.storageTier} tenantId={log.tenantId} onLoaded={onEvidenceLoaded} />;
              return (
                <p className="text-xs italic text-muted-foreground" data-testid={`text-no-raw-${log.id}`}>
                  No raw payload retained for this event — the line above is the parser's summary, not evidence.
                </p>
              );
            })()}

            <div className="text-sm">
              {log.source ? (
                <div>
                  <span className="font-medium">Source:</span> {log.source}
                </div>
              ) : (
                /* Same rule as the level badge: a projection that omitted `source`
                   must not render an authoritative-looking blank value. */
                <div className="text-muted-foreground">
                  <span className="font-medium">Source:</span> — not selected
                </div>
              )}
            </div>

            {/* EVERY field the parser extracted, not the four this grid used to
                hard-code. The ECS tree the normalizer builds — process and its
                parent, file hashes, the DNS question, HTTP status, winlog
                event_id and logon_type, cloud account, host OS, source geo, the
                MITRE technique — was fetched on every row and rendered nowhere.
                Each value narrows the search on click. */}
            <LogFieldTable log={log} onPivot={onPivot} />

            {log.iocs && log.iocs.length > 0 && (
              <div className="flex items-center gap-2">
                <span className="text-sm font-medium">IOCs:</span>
                <div className="flex flex-wrap gap-1">
                  {log.iocs.map((ioc, index) => (
                    <Badge key={ioc ?? index} variant="destructive" className="text-xs">
                      {ioc}
                    </Badge>
                  ))}
                </div>
              </div>
            )}

            <div className="flex items-center justify-between mt-2">
              <div className="text-xs text-muted-foreground">
                Click to view detailed log information and offense associations
              </div>
              <div className="flex items-center gap-2">
                {log.offenseId && (
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={(e) => {
                      e.stopPropagation();
                      // Load offense details
                      onViewOffense(log.offenseId!);
                    }}
                  >
                    <ExternalLink className="h-3 w-3 mr-1" />
                    View Offense
                  </Button>
                )}
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={(e) => {
                    e.stopPropagation();
                    // Create new offense
                    onCreateOffense(log);
                  }}
                >
                  <Plus className="h-3 w-3 mr-1" />
                  Create Offense
                </Button>
              </div>
            </div>
          </div>
        </div>
      ))}
    </div>
  );
});

/**
 * A search row, attached to a case as evidence — in one click.
 *
 * When the search came from a case (`?case=` on the deep link, set by the
 * case's Observables panel), the button attaches to THAT case with no further
 * choice. Otherwise it offers my open cases, highest triage score first. The
 * body is built by evidenceFromLog(): the RAW line as content when the row
 * still carries one, the parsed message only when it does not, and the query
 * that surfaced the row recorded in the description.
 */
function AttachToCase({ log, query, fromCaseId, fromCaseTitle }: {
  log: LogEntry;
  query: string;
  fromCaseId: string | null;
  fromCaseTitle?: string;
}) {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const { user } = useAuth();
  const [pickerOpen, setPickerOpen] = useState(false);
  const [attachedTo, setAttachedTo] = useState<{ id: string; title: string } | null>(null);
  const userId = (user as any)?.id as string | undefined;

  const myCases = useQuery<Array<{ id: string; title: string; triageScore?: number; status?: string }>>({
    queryKey: [userId ? myOpenCasesUrl(userId) : "/api/cases?mine=unknown"],
    queryFn: () => apiJson(myOpenCasesUrl(userId!)),
    enabled: !fromCaseId && pickerOpen && !!userId,
  });

  const attach = useMutation({
    mutationFn: (target: { id: string; title: string }) =>
      apiJson(caseEvidenceUrl(target.id), "POST", evidenceFromLog({
        id: log.id, timestamp: log.timestamp, source: log.source, message: log.message,
        raw: log.rawPayload?.raw == null ? null : String(log.rawPayload.raw),
        tenantId: log.tenantId,
      }, query)).then(() => target),
    onSuccess: (target) => {
      setAttachedTo(target);
      setPickerOpen(false);
      void queryClient.invalidateQueries({ queryKey: [`/api/cases/${target.id}/evidence`] });
      void queryClient.invalidateQueries({ queryKey: [`/api/cases/${target.id}`] });
      void queryClient.invalidateQueries({ queryKey: ["/api/cases"] });
      toast({ title: `Attached to ${target.title}`, description: "Saved as a log snippet; the case was rescored." });
    },
    onError: (err: any) =>
      toast({ title: "Could not attach", description: err?.message || "Operation failed", variant: "destructive" }),
  });

  if (attachedTo) {
    return (
      <Link href={`/cases/${attachedTo.id}`}>
        <Button size="sm" variant="outline" className="h-7 text-xs" data-testid="link-attached-case">
          <Paperclip className="h-3 w-3 mr-1" />
          Attached — open {attachedTo.title}
        </Button>
      </Link>
    );
  }

  if (fromCaseId) {
    return (
      <Button
        size="sm"
        variant="outline"
        className="h-7 text-xs"
        disabled={attach.isPending}
        onClick={() => attach.mutate({ id: fromCaseId, title: fromCaseTitle ?? "the case" })}
        data-testid="button-attach-to-case"
        title="Attach this line to the case this search came from, as log-snippet evidence"
      >
        {attach.isPending ? <Loader2 className="h-3 w-3 mr-1 animate-spin" /> : <Paperclip className="h-3 w-3 mr-1" />}
        Attach to case{fromCaseTitle ? `: ${fromCaseTitle}` : ""}
      </Button>
    );
  }

  return (
    <Popover open={pickerOpen} onOpenChange={setPickerOpen}>
      <PopoverTrigger asChild>
        <Button size="sm" variant="outline" className="h-7 text-xs" data-testid="button-attach-to-case" title="Attach this line to one of your open cases as log-snippet evidence">
          <Paperclip className="h-3 w-3 mr-1" />
          Add to case…
        </Button>
      </PopoverTrigger>
      <PopoverContent align="end" className="w-80 p-2">
        <div className="text-xs font-medium text-muted-foreground px-1 pb-1">My open cases, highest triage score first</div>
        {myCases.isLoading && <div className="text-xs text-muted-foreground px-1 py-2">Loading…</div>}
        {myCases.isError && <div className="text-xs text-red-400 px-1 py-2">Could not load your cases.</div>}
        {myCases.data && myCases.data.length === 0 && (
          <div className="text-xs text-muted-foreground px-1 py-2">
            No open cases are assigned to you. Take one from the queue, or open the case and search from its Observables panel.
          </div>
        )}
        <div className="max-h-64 overflow-y-auto">
          {(myCases.data ?? []).map((c) => (
            <button
              key={c.id}
              type="button"
              className="w-full text-left rounded px-2 py-1.5 text-xs hover:bg-accent/60 flex items-center gap-2"
              disabled={attach.isPending}
              onClick={() => attach.mutate({ id: c.id, title: c.title })}
              data-testid={`pick-case-${c.id}`}
            >
              <span className="font-mono text-[10px] text-muted-foreground w-6 shrink-0">{c.triageScore ?? "–"}</span>
              <span className="truncate">{c.title}</span>
            </button>
          ))}
        </div>
      </PopoverContent>
    </Popover>
  );
}

/**
 * A search row, linked to an EXISTING offense — the counterpart of
 * AttachToCase above (#129). Offers the tenant's active offenses, highest
 * risk first, with a search over title/description/id, and posts the row's
 * id to POST /api/offenses/:id/logs. The server refuses an id outside the
 * tenant and dedupes a repeat; the answer says whether the link was new.
 */
function LinkToOffense({ log, onLinked }: {
  log: LogEntry;
  onLinked: (logId: string, offense: { id: string; title: string }) => void;
}) {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [, setLocation] = useLocation();
  const [pickerOpen, setPickerOpen] = useState(false);
  const [needle, setNeedle] = useState("");
  const search = needle.trim();
  const offensesUrl = `/api/offenses?status=active&sort=risk&limit=50${search ? `&search=${encodeURIComponent(search)}` : ""}`;
  const candidates = useQuery<Array<{ id: string; title: string; severity?: string; riskScore?: number; status?: string }>>({
    queryKey: [offensesUrl],
    queryFn: () => apiJson(offensesUrl),
    enabled: pickerOpen,
  });

  const link = useMutation({
    mutationFn: (target: { id: string; title: string }) =>
      apiJson<{ linked: number; alreadyLinked: number; logCount: number }>(`/api/offenses/${target.id}/logs`, "POST", { logIds: [log.id] }).then((r) => ({ target, r })),
    onSuccess: ({ target, r }) => {
      setPickerOpen(false);
      onLinked(log.id, target);
      void queryClient.invalidateQueries({ queryKey: ["/api/offenses"] });
      void queryClient.invalidateQueries({ queryKey: [`/api/offenses/${target.id}`] });
      toast({
        title: r?.linked ? `Linked to ${target.title}` : `Already linked to ${target.title}`,
        description: r?.linked ? `This log is now evidence on the offense (${r.logCount} linked log${r.logCount === 1 ? "" : "s"}).` : "The offense already carried this log.",
        action: <ToastAction altText="Open offense" onClick={() => setLocation(`/offenses/${target.id}`)}>Open offense</ToastAction>,
      });
    },
    onError: (err: any) =>
      toast({ title: "Could not link", description: err?.message || "Operation failed", variant: "destructive" }),
  });

  return (
    <Popover open={pickerOpen} onOpenChange={setPickerOpen}>
      <PopoverTrigger asChild>
        <Button variant="outline" data-testid="button-link-to-offense" title="Add this log as evidence on an offense that already exists">
          <Link2 className="h-4 w-4 mr-2" />
          Link to offense…
        </Button>
      </PopoverTrigger>
      <PopoverContent align="start" className="w-96 p-2">
        <div className="text-xs font-medium text-muted-foreground px-1 pb-1">Active offenses, highest risk first</div>
        <Input value={needle} onChange={(e) => setNeedle(e.target.value)} placeholder="Search title, description or #id" className="h-8 text-xs mb-1" data-testid="input-link-offense-search" />
        {candidates.isLoading && <div className="text-xs text-muted-foreground px-1 py-2">Loading…</div>}
        {candidates.isError && <div className="text-xs text-red-400 px-1 py-2">Could not load offenses.</div>}
        {candidates.data && candidates.data.length === 0 && (
          <div className="text-xs text-muted-foreground px-1 py-2">No active offense matches. Create one from this log instead.</div>
        )}
        <div className="max-h-64 overflow-y-auto">
          {(candidates.data ?? []).map((o) => (
            <button
              key={o.id}
              type="button"
              className="w-full text-left rounded px-2 py-1.5 text-xs hover:bg-accent/60 flex items-center gap-2"
              disabled={link.isPending}
              onClick={() => link.mutate({ id: o.id, title: o.title })}
              data-testid={`pick-offense-${o.id}`}
            >
              <span className="font-mono text-[10px] text-muted-foreground w-8 shrink-0">{o.riskScore ?? "–"}</span>
              <span className="truncate">{o.title}</span>
              {o.severity && <Badge variant="outline" className="ml-auto text-[10px] px-1 py-0 capitalize">{o.severity}</Badge>}
            </button>
          ))}
        </div>
      </PopoverContent>
    </Popover>
  );
}

/** `embedded` — rendered as a tab of a combined screen (components/layout/TabbedScreen.tsx): no page header of its own. */
export default function LogSearchPage({ embedded = false }: { embedded?: boolean } = {}) {
  const [searchQuery, setSearchQuery] = useState("");
  // ── Search modes (V72 UX revamp; Phase 2 collapsed Filters+ExQL into one) ──
  // The old page was AI-only under a generic "Log Search" name while
  // deterministic search hid in a separately named ExQL Explorer (V72); then
  // Filters and ExQL lived behind their own tabs, three tabs total, and the
  // quick-filter fields vanished whenever an analyst was looking at the ExQL
  // box. Phase 2: ONE search bar — exact ExQL syntax, quick filters shown
  // beside it always, never behind a tab you have to find first — with
  // "Ask AI" as a second, distinct, clearly-labeled choice, not a third tab.
  const [searchMode, setSearchMode] = useState<"search" | "ai">("search");
  // Quick-filter fields — always shown alongside the search bar (not tab-gated).
  // Compiled into ExQL by buildFilterExQL() below, and ONLY consulted when the
  // bar itself is empty — the bar is authoritative the moment it has text.
  const [fSourceIp, setFSourceIp] = useState("");
  const [fText, setFText] = useState("");
  const [fUser, setFUser] = useState("");
  const [fHost, setFHost] = useState("");
  const [fOutcome, setFOutcome] = useState<OutcomeChoice>("any");
  // The search bar's raw ExQL text (kept separate from the AI textarea so
  // switching to Ask AI and back never rewrites what the analyst typed).
  const [exqlText, setExqlText] = useState("");
  // What the form will send, said on the form (lib/searchFormState.ts).
  const quickApplied = quickFiltersApply(searchMode, exqlText);
  const barStatesWindow = searchMode === "search" && queryStatesWindow(exqlText);
  // Type-ahead for the ExQL box: field-name completions and a one-keystroke
  // "sourceip 8.8.8.8" → "sourceip:8.8.8.8" fix, computed from the same field
  // catalog the engine validates against (client/src/lib/searchSuggestions.ts)
  // so nothing is ever suggested that the engine wouldn't accept.
  const [exqlSuggestions, setExqlSuggestions] = useState<SearchSuggestion[]>([]);
  const [exqlSuggestionIndex, setExqlSuggestionIndex] = useState(0);
  // Host and user names the tenant has seen, offered in the same dropdown when
  // the cursor is after `host:` / `user:` or in a bare word
  // (GET /api/logs/suggest). The field completions above are computed
  // locally and kept here so a late answer from the server merges with them.
  const [exqlValueCtx, setExqlValueCtx] = useState<ValueContext | null>(null);
  const exqlLocalSuggestionsRef = useRef<SearchSuggestion[]>([]);
  const exqlSeenNames = useSeenNames(exqlValueCtx?.kind ?? null, exqlValueCtx?.partial ?? "", exqlValueCtx !== null);
  const exqlTextareaRef = useRef<HTMLTextAreaElement>(null);
  const [timeRange, setTimeRange] = useState("24h");
  const [customStartDate, setCustomStartDate] = useState("");
  const [customEndDate, setCustomEndDate] = useState("");
  const [logLevel, setLogLevel] = useState("all");
  // Tenant scope — superadmin (MSSP operator) only. "current" follows the
  // top-bar view; "all" is the aggregate; "custom" fans one query out across a
  // selected tenant set (sweep). The old single dropdown sent body.tenantId,
  // which the header-first selector silently outranked — it LOOKED like a
  // per-search tenant choice and was a no-op. These fields are authoritative
  // per request and the server refuses them (403) for non-superadmins.
  const [tenantScope, setTenantScope] = useState<"current" | "all" | "custom">("current");
  const [selectedTenants, setSelectedTenants] = useState<Set<string>>(new Set());
  const [categoryFilter, setCategoryFilter] = useState("all");
  const [sourceFilter, setSourceFilter] = useState("all");
  const [searchResults, setSearchResults] = useState<SearchResult | null>(null);
  // The first screen (lib/logSearchLayout.ts): the form folds once there are
  // results, the summary is one line until opened, and events are a table.
  const [formChoice, setFormChoice] = useState<FormChoice>(null);
  const [summaryOpen, setSummaryOpen] = useState(false);
  const [entriesView, setEntriesViewState] = useState<EntriesView>(() => { try { return entriesViewFrom(localStorage.getItem(ENTRIES_VIEW_KEY)); } catch { return "table"; } });
  const formFolded = formIsFolded(formChoice, !!searchResults);
  const fold = formFolded ? "hidden" : "";
  const activeFilters = filterSummary({
    queryStatesWindow: barStatesWindow, timeRange, startDate: customStartDate, endDate: customEndDate, logLevel, category: categoryFilter, source: sourceFilter,
    quick: [["Host", fHost], ["Source IP", fSourceIp], ["Message", fText], ["User", fUser], ["Outcome", fOutcome === "any" ? "" : fOutcome]], quickApplied,
  });
  const setEntriesView = (v: EntriesView) => { setEntriesViewState(v); try { localStorage.setItem(ENTRIES_VIEW_KEY, v); } catch { /* private mode: the choice lasts for this page */ } };
  // A total the page did not wait for (lib/pendingTotal.ts): ask for it once, and
  // settle it — the exact number, or the floor as it was — only if this result is
  // still the one on screen.
  useEffect(() => {
    if (!totalCanBeCompleted(searchResults)) return;
    const asked = searchResults!;
    let current = true;
    const settle = (reply: any) => { if (current) setSearchResults((now) => (now === asked ? withTotalReply(asked, reply) : now)); };
    apiJson<any>("/api/exql/execute", "POST", totalRequestBody(asked)).then(settle, () => settle(null));
    return () => { current = false; };
  }, [searchResults]);
  // Events, or a table of groups / projected rows — lib/resultShape.ts decides what is drawn and what it is called.
  const shape = useMemo(() => resultShape(searchResults?.logs, searchResults?.query), [searchResults]);
  // The fields the result on screen was RUN with, and the sweep a "Search the
  // remaining N tenants" run is to be merged into (keyed by that run's own
  // request, so a different search finishing first can never be merged).
  const resultFieldsRef = useRef<SearchRunFields | null>(null);
  const sweepMergeRef = useRef<{ vars: unknown; base: SearchResult } | null>(null);
  const [selectedLog, setSelectedLog] = useState<LogEntry | null>(null);
  // The case a deep link came from (`?case=`), kept after the URL is cleaned:
  // Log Search names it and attaches results to it.
  const [fromCaseId, setFromCaseId] = useState<string | null>(null);
  // The query that last RAN. The URL is written from it on every run, and the
  // deep-link effect below re-runs the URL's query only when it is not this
  // one — so writing the URL never re-runs the search that wrote it.
  const lastRunRef = useRef("");
  // Read through a ref by the pivot handler below, whose identity must not
  // change when the case does (every row holds it; the row memo depends on it).
  const fromCaseIdRef = useRef<string | null>(null);
  useEffect(() => { fromCaseIdRef.current = fromCaseId; }, [fromCaseId]);
  // Raw vs parsed rendering of the result list. Off by default so the familiar
  // parsed view is unchanged; on, every card shows the verbatim device line.
  const [showRaw, setShowRaw] = useState(false);
  const [selectedOffense, setSelectedOffense] = useState<OffenseInfo | null>(null);
  const [isLogDetailOpen, setIsLogDetailOpen] = useState(false);
  const [isOffenseDetailOpen, setIsOffenseDetailOpen] = useState(false);
  const [showSuggestions, setShowSuggestions] = useState(false);
  const [queryHistory, setQueryHistory] = useState<string[]>([]);
  const [savedSearches, setSavedSearches] = useState<{ name: string; query: string; filters: any }[]>([]);
  const { toast } = useToast();
  const { role } = useRole();
  const isSuperAdmin = role === "superadmin";
  // Hide "Ask AI" (and everything AI-flavored below it) when no model is
  // actually reachable for this tenant/user — the box used to always show
  // and fail quietly per-search instead.
  //
  // CC-03 (Hotfix Bug Assessment, 2026-10-01): the check must ask about the
  // SAME tenant a real sweep would actually resolve AI translation against
  // (see aiSearchTenantScope.ts) — otherwise a superadmin viewing the
  // cross-tenant aggregate while sweeping specific tenants gets an answer
  // for the wrong one.
  const aiTenantHint = useMemo(
    () => aiAvailabilityTenantHint({
      isSuperAdmin,
      viewingAllTenants: getSelectedTenant() === "all",
      tenantScope,
      selectedTenants,
    }),
    [isSuperAdmin, tenantScope, selectedTenants],
  );
  const { available: aiAvailable, loading: aiAvailableLoading } = useAiSearchAvailable(aiTenantHint);
  const [, setLocation] = useLocation();
  const queryClient = useQueryClient();

  const loadSavedData = () => {
    const history = localStorage.getItem('logSearchHistory');
    const saved = localStorage.getItem('savedSearches');
    if (history) { try { setQueryHistory(JSON.parse(history)); } catch { localStorage.removeItem('logSearchHistory'); } }
    if (saved) { try { setSavedSearches(JSON.parse(saved)); } catch { localStorage.removeItem('savedSearches'); } }
  };

  const saveQueryToHistory = (query: string) => {
    const newHistory = [query, ...queryHistory.filter(q => q !== query)].slice(0, 10);
    setQueryHistory(newHistory);
    localStorage.setItem('logSearchHistory', JSON.stringify(newHistory));
  };

  // Team saved searches — the server-backed store (/saved-searches page,
  // scheduler, alerting) that the whole tenant sees. New saves land HERE;
  // the localStorage list below is legacy "this browser only" data kept
  // readable with a one-click migration.
  const { data: teamSavedSearches = [] } = useQuery<Array<{ id: string; name: string; query: string; description?: string; inherited?: boolean; inheritedFrom?: string | null }>>({
    queryKey: ["/api/saved-searches"],
  });

  /**
   * What a saved search stores: the EXECUTED ExQL the server handed back
   * with the results — window and dropdown filters already in the text — so
   * the Saved Searches page, the scheduler and "open in Log Search" all run
   * exactly what ran here. It used to store the Ask AI textarea's English,
   * with no range, and the scheduler ran that prose as ExQL.
   */
  const savedSearchDescription = () => {
    const range = timeRange === "custom"
      ? `custom ${customStartDate || "…"} → ${customEndDate || "…"}`
      : `last ${timeRange}`;
    const filters = [
      logLevel !== "all" ? `level ${logLevel}` : "",
      categoryFilter !== "all" ? `category ${categoryFilter}` : "",
      sourceFilter !== "all" ? `source ${sourceFilter}` : "",
    ].filter(Boolean).join(", ");
    return `Saved from Log Search — ${range}${filters ? ` · ${filters}` : ""}`;
  };
  const saveSearchMutation = useMutation({
    mutationFn: ({ name, query }: { name: string; query: string }) =>
      apiJson("/api/saved-searches", "POST", {
        name,
        query,
        description: savedSearchDescription(),
        tags: ["log-search"],
      }),
    onSuccess: (_d, { name }) => {
      queryClient.invalidateQueries({ queryKey: ["/api/saved-searches"] });
      toast({ title: "Search Saved", description: `"${name}" is saved for the whole team (see Saved Searches)` });
    },
    onError: (err: any) => {
      toast({ title: "Failed to save search", description: err?.message || "Operation failed", variant: "destructive" });
    },
  });
  const saveSearch = (name: string) => {
    const ran = searchResults?.query?.trim();
    if (!ran) {
      toast({ title: "Run a search first", description: "Save stores the exact query that ran, with its window and filters.", variant: "destructive" });
      return;
    }
    saveSearchMutation.mutate({ name, query: ran });
  };

  // Move one legacy browser-local search into the team store, then drop the
  // local copy so it stops shadowing the server one.
  const migrateLocalSearch = async (saved: { name: string; query: string }) => {
    try {
      await apiJson("/api/saved-searches", "POST", {
        name: saved.name,
        query: saved.query,
        description: "Migrated from this browser's local saved searches",
        tags: ["log-search"],
      });
      const remaining = savedSearches.filter((x) => x.name !== saved.name);
      setSavedSearches(remaining);
      localStorage.setItem("savedSearches", JSON.stringify(remaining));
      queryClient.invalidateQueries({ queryKey: ["/api/saved-searches"] });
      toast({ title: "Moved to team searches", description: `"${saved.name}" is now visible to the whole team` });
    } catch (err: any) {
      toast({ title: "Migration failed", description: err?.message || "Operation failed", variant: "destructive" });
    }
  };

  const loadSavedSearch = (saved: { name: string; query: string; filters: any }) => {
    setSearchQuery(saved.query);
    setTimeRange(saved.filters.timeRange || "24h");
    setCustomStartDate(saved.filters.customStartDate || "");
    setCustomEndDate(saved.filters.customEndDate || "");
    setLogLevel(saved.filters.logLevel || "all");
    setCategoryFilter(saved.filters.categoryFilter || "all");
    setSourceFilter(saved.filters.sourceFilter || "all");
  };

  useEffect(() => {
    loadSavedData();
  }, []);

  const { data: tenants = [], isError: tenantsError } = useQuery<any[]>({
    queryKey: ["/api/tenants"],
    enabled: isSuperAdmin,
  });

  // MSSP analyst grants — the customer tenants a non-superadmin may view/sweep
  // (server-enforced on every request; this only shapes the UI). Empty for the
  // single-tenant majority, which also hides the whole scope control.
  const { data: myGrants } = useQuery<{ homeTenantId: string; grants: Array<{ tenantId: string; tenantName: string }> }>({
    queryKey: ["/api/users/me/tenant-grants"],
    staleTime: 300_000,
    retry: false,
    enabled: !isSuperAdmin,
  });
  const grantList = myGrants?.grants ?? [];
  const canScopeTenants = isSuperAdmin || grantList.length > 0;
  // The tenants offered by the sweep picker: everything for superadmins, the
  // granted set for MSSP analysts.
  const scopeTenantOptions: Array<{ id: string; name: string }> = isSuperAdmin
    ? (Array.isArray(tenants) ? tenants : []).map((t: any) => ({ id: t.id, name: t.name ?? t.id }))
    : grantList.map((g) => ({ id: g.tenantId, name: g.tenantName }));
  // How many tenants one sweep may name on THIS deployment — 20 per data node,
  // computed by the server that enforces it (GET /api/logs/sweep-capacity), so
  // the picker stops where the server would refuse, and says why.
  const { data: sweepCapacity } = useQuery<SweepCapacity>({
    queryKey: ["/api/logs/sweep-capacity"],
    enabled: canScopeTenants,
    staleTime: 30_000,
    retry: false,
  });
  const sweepLimit = sweepLimitOf(sweepCapacity);

  // The aggregated view (tenant hierarchy, phase 3): with it on, a search with
  // no explicit scope IS a sweep over the parent's set — the server runs the
  // same fan-out, chunked to the deployment's limit, and labels every row.
  const { on: aggregatedView, scope: aggregationScope } = useAggregatedView();
  const tenantNameById = useMemo(() => {
    const m = new Map<string, string>();
    for (const t of Array.isArray(tenants) ? tenants : []) m.set(t.id, t.name ?? t.id);
    for (const g of grantList) m.set(g.tenantId, g.tenantName);
    if (aggregationScope?.homeTenantId && aggregationScope.homeTenantName) m.set(aggregationScope.homeTenantId, aggregationScope.homeTenantName);
    for (const t of aggregationScope?.tenants ?? []) m.set(t.tenantId, t.tenantName);
    return m;
  }, [tenants, grantList, aggregationScope]);

  // The scope fields sent with every search request. Empty custom selection
  // falls back to the current view rather than sending an empty sweep.
  const tenantScopeFields = () =>
    !canScopeTenants ? {}
    : tenantScope === "all" && isSuperAdmin ? { scopeAll: true }
    : tenantScope === "custom" && selectedTenants.size > 0 ? { tenantIds: Array.from(selectedTenants) }
    : {};

  /**
   * The body EVERY search request carries for the query given: the window the
   * operator chose (custom bounds included), the level/category/source filters
   * and the tenant scope. One builder, because the narrow path, the refetch
   * after Create Offense and the "hits by tenant" chip each used to assemble
   * their own subset — a narrowed search sent `timeRange: "custom"` without
   * its dates, which the server read as the last 24 hours then and refuses
   * now, and dropped the category and source filters, so the rows that came
   * back were not the rows
   * the analyst had just been looking at.
   */
  /**
   * A custom range with neither bound filled — an incomplete window, and the
   * page could not describe truthfully what running it would search.
   *
   * EXSIEM-106-008: this used to say "the server reads `custom` with no dates
   * as the last 24 hours", and so did the toast below. That had stopped being
   * true: the route injected no bound at all, and what the analyst got then
   * depended on the SHAPE of their query — an implicit last-24h base for a
   * pipe-first query, an unbounded whole-table scan for anything else. The
   * route now answers an incomplete custom range with a 400
   * (INCOMPLETE_CUSTOM_RANGE), so this is the page refusing early and saying
   * why, not the page papering over a silent server default.
   */
  const unboundedCustomRange = () =>
    timeRange === "custom" && !localInputToIso(customStartDate) && !localInputToIso(customEndDate);

  const currentSearchFields = (query: string): SearchRunFields => ({
    query,
    timeRange,
    startDate: timeRange === "custom" ? localInputToIso(customStartDate) : undefined,
    endDate:   timeRange === "custom" ? localInputToIso(customEndDate)   : undefined,
    logLevel: logLevel === "all" ? "" : logLevel,
    category: categoryFilter === "all" ? undefined : categoryFilter,
    source: sourceFilter === "all" ? undefined : sourceFilter,
    // H-102-02: only the Ask AI tab may invoke a model. Search mode (the
    // default, and whatever the bar compiles to when it's empty) is always
    // deterministic, regardless of what the query text happens to look like.
    executionMode: searchMode === "ai" ? "interpreted" : "deterministic",
    ...tenantScopeFields(),
  });

  const fromCase = useQuery<{ id: string; title: string }>({
    queryKey: [`/api/cases/${fromCaseId}`],
    queryFn: () => apiJson(`/api/cases/${fromCaseId}`),
    enabled: !!fromCaseId,
  });

  const searchMutation = useMutation({
    mutationFn: async (searchData: {
      query: string;
      timeRange: string;
      startDate?: string;
      endDate?: string;
      logLevel: string;
      category?: string;
      source?: string;
      scopeAll?: boolean;
      tenantIds?: string[];
      executionMode?: "deterministic" | "interpreted";
      broadenToRawEvidence?: boolean;
    }) => {
      return apiJson<SearchResult>("/api/logs/ai-search", "POST", searchData);
    },
    onSuccess: (data: any, variables) => {
      // "Search the remaining N tenants" completes the sweep on screen: its
      // answer is merged into that sweep, with every verdict (total,
      // reliability, completeness, who is still not searched) re-derived from
      // the combined legs by the server's own rules (shared/sweep.ts).
      const mergeBase = sweepMergeRef.current;
      if (mergeBase?.vars === variables) {
        sweepMergeRef.current = null;
        if (data?.sweep) data = mergeSweepResults(mergeBase.base, data);
      } else {
        resultFieldsRef.current = variables as SearchRunFields;
      }
      // V72-AI-001: an aggregate zero contradicted by matching evidence ships
      // its evidence in aggregateFallbackEvidence (the aggregate's own rows are
      // empty). Surface those rows in the normal table — clearly labeled by the
      // unverified-zero banner — so the analyst sees the matching events, not a
      // blank screen under a red warning.
      if (data?.reliability === "unverified-zero" && data.aggregateFallbackEvidence?.rows?.length) {
        data = { ...data, logs: data.aggregateFallbackEvidence.rows };
      }
      setSearchResults(data);
      // H-101-01: a sweep's unverified-zero/fallback state is derived from its
      // PER-TENANT receipts (tenantCounts) — there is no single top-level
      // aggregateFallbackEvidence to quote a count from, so the toast must not
      // claim one (it used to silently read "0 matching event(s) exist" via the
      // `?? 0` default, which is the opposite of what the state means).
      //
      // M-102-04: a tenant leg that THREW (t.error set) has reliability null —
      // this filter used to miss it entirely, so a sweep where one tenant was
      // never actually searched could toast a plain "Sweep Completed" with no
      // caveat at all. Count error legs alongside fallback/unverified-zero.
      const sweepCaveatTenants = data?.sweep
        ? ((data.tenantCounts ?? []) as any[]).filter((t) => t.reliability === "unverified-zero" || t.hotStoreFallback || t.error)
        : [];
      // EXSIEM-109-011: a partial multi-tier answer is not "Search Completed —
      // Found N"; the receipt (data.completeness) says what is missing.
      const partialAnswer = !!data?.completeness?.partial;
      // Tenants the sweep's time budget never reached: the receipt already
      // reads partial (sweepCompleteness); the toast names how many, and where
      // to finish the job.
      const unreached: Array<{ reason: string }> = data?.sweep ? (data.notSearchedTenants ?? []) : [];
      const sweepTenants = data?.tenantCounts?.length ?? 0;
      const unreachedNote = unreached.length > 0
        ? ` ${unreached.length} ${notSearchedLabel(unreached[0].reason)} — use “Search the remaining ${unreached.length}” below.`
        : "";
      toast({
        title: data?.sweep
          ? (sweepCaveatTenants.length > 0 ? "Sweep completed — some tenants need review" : partialAnswer ? "Sweep completed — partial result" : "Sweep Completed")
          : data?.reliability === "unverified-zero" ? "Query matched 0 — but matching evidence exists"
          : partialAnswer ? "Search completed — partial result" : "Search Completed",
        description: data?.sweep
          ? (sweepCaveatTenants.length > 0
              ? `${sweepCaveatTenants.length} of ${sweepTenants} tenant(s) returned fallback, unverified or failed results — see the marked badges.${unreachedNote}`
              : unreached.length > 0
              ? `Found ${countWithBound(data.totalCount, data.completeness)} matching logs in ${sweepTenants - unreached.length} of ${sweepTenants} tenant(s).${unreachedNote}`
              : `Found ${countWithBound(data.totalCount, data.completeness)} matching logs across ${sweepTenants} tenant(s) in ${data.executionTime}ms`)
          : data?.reliability === "unverified-zero"
          ? `The executed query found nothing, yet ${data.aggregateFallbackEvidence?.total ?? 0} matching event(s) exist — review the evidence and refine the query.`
          : data.hotStoreFallback
          ? `The query matched 0 directly — showing ${data.totalCount} evidence-store match(es), in ${data.executionTime}ms`
          // An aggregate returns groups: "Found 1 matching logs" over a timechart of 72 events named the wrong thing.
          : `${queryAggregates(data.query) ? `Returned ${countWithBound(data.totalCount, data.completeness)} group(s)` : `Found ${countWithBound(data.totalCount, data.completeness)} matching logs`} in ${data.executionTime}ms${partialAnswer ? " — not every tier answered; see the notice above the results" : ""}`,
        ...((!data?.sweep && data?.reliability === "unverified-zero") || (data?.sweep && sweepCaveatTenants.length > 0) ? { variant: "destructive" as const } : {}),
      });
    },
    onError: (error: any, variables) => {
      // A failed "search the remaining tenants" leaves the sweep on screen as it was.
      if (sweepMergeRef.current?.vars === variables) sweepMergeRef.current = null;
      toast({
        title: "Search Failed",
        description: error?.message || 'Operation failed',
        variant: "destructive",
      });
    },
  });

  // Deep link from the global search palette (⌘K): /log-search?q=… arrives with
  // the analyst's words already typed, so run the search instead of making them
  // type it a second time.
  //
  // Keyed on wouter's useSearch rather than read once on mount, because the
  // palette is reachable FROM this page: navigating /log-search → /log-search
  // changes only the query string, so nothing remounts and a mount-only read
  // would silently ignore the second search.
  const searchString = useSearch();

  useEffect(() => {
    // The URL is the last RUN — written by the palette, a case's Observables
    // chip, or this page itself after any search. It stays: Back from a row,
    // an offense or a case returns to the results that were on screen, a
    // refresh keeps them. It used to be stripped after one run so a later
    // refresh would not re-run an edited-away query; now the URL tracks what
    // ran, so what it re-runs is what was on screen.
    const view = decodeQueueState(searchString, LOG_SEARCH_SPEC);
    if (view.case) setFromCaseId(view.case);
    const q = view.q.trim();
    if (!q || q === lastRunRef.current) return;
    lastRunRef.current = q;
    setSearchQuery(q);
    saveQueryToHistory(q);
    if (view.range !== timeRange) setTimeRange(view.range);
    // A restored custom range used to feed THIS run only: the From/To inputs
    // stayed blank, so the next narrow or tenant chip sent `custom` with no
    // dates — an incomplete window (EXSIEM-106-008). Put the bounds back in
    // the inputs the next request is built from.
    if (view.range === "custom") {
      setCustomStartDate(isoToLocalInput(view.from));
      setCustomEndDate(isoToLocalInput(view.to));
    }
    // The mode a run came from, not just its text — without this, returning
    // from an "Ask AI" search always reopened on the search bar, so the box
    // actually holding what ran was never the one on screen. (A stale "ai"
    // deep link from before AI was disabled for this tenant is caught by the
    // aiAvailable effect below, once that check has actually resolved.)
    if (view.mode !== searchMode) setSearchMode(view.mode as typeof searchMode);
    if (view.mode !== "ai") setExqlText(q);
    // CC-05/M-101-05 (Hotfix Bug Assessment, 2026-10-01): the URL used to
    // carry only the query and time range, so Back or a shared link reset the
    // Level/Category/Source dropdowns to "all" and a sweep's tenant scope to
    // "current" — a filtered, scoped run read back as its own broader,
    // unscoped one. Restore the UI controls AND feed the decoded values
    // straight into this run (never the not-yet-updated component state).
    setLogLevel(view.level || "all");
    setCategoryFilter(view.category || "all");
    setSourceFilter(view.source || "all");
    setTenantScope(view.scope as typeof tenantScope);
    const tenants = view.tenants ? view.tenants.split(",").filter(Boolean) : [];
    setSelectedTenants(new Set(tenants));
    // EXSIEM-106-008: a link written before every sending site was guarded can
    // carry `range=custom` with both bounds empty — the one request shape the
    // route refuses. The check is on the DECODED link, not component state,
    // because that is what this run sends. The controls above are already
    // restored, so the From/To inputs the message points at are on screen and
    // one fill away from a run; the alternative is a 400 the analyst would have
    // to read out of the network tab.
    if (view.range === "custom" && !view.from && !view.to) {
      toast({ title: "This link's custom range has no dates", description: "The link records a custom time range but neither bound, so it names no window. Fill in From or To, or pick a preset, and search again.", variant: "destructive" });
      return;
    }
    searchMutation.mutate({
      query: q,
      timeRange: view.range,
      startDate: view.range === "custom" ? view.from || undefined : undefined,
      endDate: view.range === "custom" ? view.to || undefined : undefined,
      logLevel: view.level,
      category: view.category || undefined,
      source: view.source || undefined,
      // H-102-02: a restored deep link must honor the mode it was run under —
      // an "ai" link stays interpreted, everything else (including a stale/
      // unrecognized mode) is deterministic, same default as a fresh search.
      executionMode: view.mode === "ai" ? "interpreted" : "deterministic",
      ...(view.scope === "all" ? { scopeAll: true }
        : view.scope === "custom" && tenants.length > 0 ? { tenantIds: tenants }
        : {}),
    });
    // The dependency list is intentionally narrower than what the effect reads.
  }, [searchString]);

  // A deep link (or a search made while AI was still configured) can land on
  // "ai" mode; once the availability check actually resolves, drop back to
  // the search bar if it turns out AI isn't reachable. Waiting for
  // aiAvailableLoading to clear avoids racing the restore effect above, which
  // reads aiAvailable's default (false) before this query has had a chance
  // to answer.
  useEffect(() => {
    if (!aiAvailableLoading && !aiAvailable && searchMode === "ai") setSearchMode("search");
  }, [aiAvailableLoading, aiAvailable, searchMode]);

  /**
   * Put a run in the URL — the query that ran, its range, filters and
   * tenant scope, its mode and the case it came from — reading every value
   * from the fields the search was ACTUALLY sent with (never from the live
   * search box or component state, which can already have moved on by the
   * time a result renders).
   */
  const rememberRun = (fields: SearchRunFields) => {
    lastRunRef.current = fields.query;
    syncQueueUrl(encodeQueueState(searchRunToQueueState(fields, fromCaseId ?? "", searchMode), LOG_SEARCH_SPEC));
  };

  /**
   * Run a search and remember its full receipt in the URL — the one path
   * every search-triggering control uses (CC-05/06/07, Hotfix Bug Assessment
   * 2026-10-01), so the URL, the case-evidence attachment and a tenant
   * drill-down all agree on exactly what ran instead of three call sites
   * each assembling their own partial, drifting copy.
   */
  const runSearch = (query: string, scopeOverride?: { scopeAll?: true; tenantIds?: string[] }) => {
    if (unboundedCustomRange()) {
      toast({ title: "Custom range needs a From or To", description: "Fill in at least one bound of the custom range, or pick a preset — a custom range with no dates names no window, and the server refuses it.", variant: "destructive" });
      return;
    }
    const fields: SearchRunFields = scopeOverride
      ? { ...currentSearchFields(query), scopeAll: scopeOverride.scopeAll, tenantIds: scopeOverride.tenantIds }
      : currentSearchFields(query);
    searchMutation.mutate(fields);
    rememberRun(fields);
  };

  /**
   * "Search the remaining N tenants": the same sweep — its executed query and
   * the fields it ran with, never the live controls — over exactly the tenants
   * its time budget did not reach. The answer is merged into the sweep on
   * screen (onSuccess above); the URL keeps naming the whole sweep.
   */
  const searchRemainingTenants = () => {
    const base = searchResults;
    const remaining = (base?.notSearchedTenants ?? []).map((t) => t.tenantId);
    if (!base?.sweep || remaining.length === 0) return;
    const ran = resultFieldsRef.current ?? currentSearchFields(base.query);
    const vars: SearchRunFields = { ...ran, query: base.query, scopeAll: undefined, tenantIds: remaining };
    sweepMergeRef.current = { vars, base };
    searchMutation.mutate(vars);
  };

  /**
   * Run a saved search exactly as stored: its text is the executed ExQL
   * (window and filters in the text), so it goes into the search bar, in
   * Search mode, deterministically — and the Time Range control is set to
   * the preset the text carries, so the page describes the run truthfully.
   * Loading one used to only fill the Ask AI box, without running anything.
   */
  const runSavedSearch = (query: string) => {
    const q = query.trim();
    if (!q) return;
    const preset = presetRangeOf(q);
    // EXSIEM-106-008: a stored query whose text carries no preset range runs on
    // the page's own Time Range — which can be a custom one with neither bound,
    // the request the route now refuses. Only the preset-less case can reach it;
    // a preset overrides the picker two lines down.
    if (!preset && unboundedCustomRange()) {
      toast({ title: "Custom range needs a From or To", description: "This saved search names no time range of its own, so it runs on the range above — fill in a bound of the custom range, or pick a preset.", variant: "destructive" });
      return;
    }
    setExqlText(q);
    setSearchMode("search");
    if (preset) setTimeRange(preset);
    const fields: SearchRunFields = {
      ...currentSearchFields(q),
      ...(preset ? { timeRange: preset, startDate: undefined, endDate: undefined } : {}),
      executionMode: "deterministic",
    };
    searchMutation.mutate(fields);
    lastRunRef.current = q;
    syncQueueUrl(encodeQueueState(searchRunToQueueState(fields, fromCaseId ?? "", "search"), LOG_SEARCH_SPEC));
  };

  // Learned NL→ExQL searches the AI generator has saved for this tenant —
  // shown so analysts can review and prune what the system has learned.
  const { data: learnedData } = useQuery<{ learned: LearnedSearch[] }>({
    queryKey: ["/api/exql/learned"],
    enabled: aiAvailable,
  });
  const learnedSearches = learnedData?.learned ?? [];

  const deleteLearnedMutation = useMutation({
    mutationFn: async (id: string) => apiJson(`/api/exql/learned/${id}`, "DELETE"),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/exql/learned"] });
      toast({ title: "Removed", description: "Learned search deleted." });
    },
    onError: (error: any) => toast({ title: "Delete failed", description: error?.message || "Operation failed", variant: "destructive" }),
  });

  const clearLearnedMutation = useMutation({
    mutationFn: async () => apiJson("/api/exql/learned", "DELETE"),
    onSuccess: (data: any) => {
      queryClient.invalidateQueries({ queryKey: ["/api/exql/learned"] });
      toast({ title: "Cleared", description: `Removed ${data?.removed ?? 0} learned searches.` });
    },
    onError: (error: any) => toast({ title: "Clear failed", description: error?.message || "Operation failed", variant: "destructive" }),
  });

  const createOffenseMutation = useMutation({
    mutationFn: async (offenseData: any) => {
      return apiJson("/api/offenses", "POST", offenseData);
    },
    onSuccess: (data: any, vars: any) => {
      // The detail panel and the result rows render snapshots. Apply the created
      // offense to them, so "Create Offense" gives way to the linked offense at
      // once — the panel used to keep offering Create after a 201 (the snapshot
      // never learned its offenseId), and the natural second click created a
      // second offense for the same log.
      const linkedIds: string[] = Array.isArray(vars?.logIds) ? vars.logIds : [];
      if (data?.id) {
        const patch = { offenseId: data.id as string, offenseTitle: (data.title as string) ?? "Offense" };
        setSelectedLog((prev) => (prev && linkedIds.includes(prev.id) ? { ...prev, ...patch } : prev));
        setSearchResults((prev) => (prev ? { ...prev, logs: prev.logs.map((l) => (linkedIds.includes(l.id) ? { ...l, ...patch } : l)) } : prev));
      }
      toast({
        title: "Offense Created",
        description: data?.title ? `${data.title} — this log is linked to it.` : "New offense has been created successfully",
        action: data?.id ? (
          <ToastAction altText="Open offense" onClick={() => setLocation(`/offenses/${data.id}`)}>Open offense</ToastAction>
        ) : undefined,
      });
      queryClient.invalidateQueries({ queryKey: ["/api/offenses"] });
      // Refresh search results to show the new offense association — the
      // query that ACTUALLY ran (searchResults.query), not the live search
      // box, which in "search" mode holds something the box never even
      // compiled (buildFilterExQL/exqlText are authoritative there instead).
      const ranQuery = searchResults?.query ?? searchQuery;
      if (ranQuery) runSearch(ranQuery);
    },
    onError: (error: any) => {
      toast({
        title: "Failed to Create Offense",
        description: error?.message || 'Operation failed',
        variant: "destructive",
      });
    },
  });

  // Compile the Filters form into deterministic ExQL — client-built from
  // allowlisted fields with CANONICAL values (level is warn, not warning), so
  // what runs is exactly what the form shows and no model is ever consulted.
  // The executed query comes back in the results banner, teaching the DSL.
  const buildFilterExQL = (): string | null => {
    const parts: string[] = ["logs"];
    const ip = fSourceIp.trim();
    if (ip) parts.push(`sourceIp:${ip}`);
    const usr = fUser.trim();
    if (usr) parts.push(`user:${usr}`);
    const host = fHost.trim();
    if (host) parts.push(nameToken({ kind: "host", partial: host, replaceStart: 0, replaceEnd: 0, field: "host" }, host));
    if (logLevel !== "all" && logLevel) parts.push(`level:${logLevel}`);
    // HNA-001 (New-Analyst Log Search Assessment, 2026-10-01): a bare quoted
    // fragment ("ransomware") went through the engine's free-text keyword
    // residue stripper, which silently dropped a single unrecognized term
    // and truncated multi-word phrases ("Failed password" → message contains
    // "password") — while the page's own receipt still read "Exact search —
    // ran verbatim." Compiling to the explicit message: shortcut bypasses
    // that stripper entirely, so the predicate that runs is the predicate
    // the receipt claims ran.
    const text = fText.trim();
    if (text) parts.push(`message:"${text.replace(/"/g, "")}"`);
    if (parts.length === 1 && categoryFilter === "all" && sourceFilter === "all" && fOutcome === "any") return null;
    return `${parts.join(" ")}${outcomeClause(fOutcome)} | head 200`;
  };

  const handleSearch = () => {
    // Ask AI sends the natural-language question. Otherwise, the search bar
    // is authoritative the moment it has text (exact ExQL, verbatim); an
    // EMPTY bar falls back to whatever the quick-filter fields compile to —
    // the bar is never required just to use the fields.
    let effectiveQuery: string;
    if (searchMode === "ai") {
      if (!searchQuery.trim()) {
        toast({
          title: "Search Required",
          description: "Please enter a search query",
          variant: "destructive",
        });
        return;
      }
      effectiveQuery = searchQuery;
      saveQueryToHistory(searchQuery);
    } else if (exqlText.trim()) {
      effectiveQuery = exqlText.trim();
    } else {
      const built = buildFilterExQL();
      if (!built) {
        toast({ title: "Add a search", description: "Type an ExQL query above, fill in a quick filter (IP, text, user, outcome, level, category, or source) — or use Show recent logs.", variant: "destructive" });
        return;
      }
      effectiveQuery = built;
    }
    setShowSuggestions(false);
    runSearch(effectiveQuery);
  };

  const getThreatLevelColor = (level: string | null | undefined) => {
    switch ((level ?? '').toLowerCase()) {
      case "critical": return "text-red-600 bg-red-50";
      case "high": return "text-orange-600 bg-orange-50";
      case "medium": return "text-yellow-600 bg-yellow-50";
      case "low": return "text-green-600 bg-green-50";
      default: return "text-muted-foreground bg-muted";
    }
  };

  const loadOffenseDetails = useCallback(async (offenseId: string) => {
    try {
      const response = await apiRequest(`/api/offenses/${offenseId}`, "GET");
      const offense = await response.json();
      setSelectedOffense(offense);
      setIsOffenseDetailOpen(true);
    } catch (error) {
      toast({
        title: "Failed to Load Offense",
        description: "Could not load offense details",
        variant: "destructive",
      });
    }
  }, [toast]);

  const createOffenseFromLog = useCallback((log: LogEntry) => {
    const offenseData = {
      title: `Security Incident - ${log.category}`,
      description: `Automated offense created from log: ${log.message}`,
      severity: log.threatScore && log.threatScore > 70 ? "high" : 
               log.threatScore && log.threatScore > 40 ? "medium" : "low",
      category: log.category,
      source: log.source,
      riskScore: log.threatScore || 50,
      logIds: [log.id], // Link this log to the offense
    };

    createOffenseMutation.mutate(offenseData);
  }, [createOffenseMutation.mutate]);

  const openLogDetail = useCallback((log: LogEntry) => {
    setSelectedLog(log);
    setIsLogDetailOpen(true);
  }, []);

  // A row linked to an existing offense shows that offense at once — the same
  // snapshot patch Create Offense applies, so the panel and the result list
  // never keep offering a link the server already holds.
  const applyOffenseLink = useCallback((logId: string, offense: { id: string; title: string }) => {
    const patch = { offenseId: offense.id, offenseTitle: offense.title };
    setSelectedLog((prev) => (prev && prev.id === logId ? { ...prev, ...patch } : prev));
    setSearchResults((prev) => (prev ? { ...prev, logs: prev.logs.map((l) => (l.id === logId ? { ...l, ...patch } : l)) } : prev));
  }, []);

  // An archived row's retained documents, once loaded, go ON THE ROW — in the
  // result list and in the open detail — so card, detail and export agree.
  const applyEvidence = useCallback((logId: string, evidence: Evidence) => {
    const patch = {
      rawPayload: (evidence.state === "retained" ? evidence.rawPayload : null) as LogEntry["rawPayload"],
      normalizedPayload: (evidence.state === "retained" ? evidence.normalizedPayload : null) as LogEntry["normalizedPayload"],
      payloadFetched: true,
      storageTier: evidence.state === "retained" || evidence.state === "not_retained" ? evidence.tier : undefined,
    };
    setSelectedLog((prev) => (prev && prev.id === logId ? { ...prev, ...patch } : prev));
    setSearchResults((prev) => (prev ? { ...prev, logs: prev.logs.map((l) => (l.id === logId ? { ...l, ...patch } : l)) } : prev));
  }, []);

  /**
   * The live query text, read by refineSearch without being one of its deps.
   *
   * `searchQuery` in that dependency list would give every row a NEW onPivot on
   * each keystroke, which is exactly what the memo around LogResultsList exists
   * to prevent — 200 heavy cards re-reconciling per character typed. Reading it
   * from a ref keeps the handler's identity stable for the whole result set.
   */
  const searchQueryRef = useRef(searchQuery);
  searchQueryRef.current = searchQuery;
  /** The query that RAN — the executed ExQL behind the results on screen — read the same way. */
  const ranQueryRef = useRef("");
  ranQueryRef.current = searchResults?.query ?? "";
  /** Same again: the window, filters and scope of the moment, without any of them becoming a dep. */
  const searchFieldsRef = useRef(currentSearchFields);
  searchFieldsRef.current = currentSearchFields;
  const unboundedCustomRangeRef = useRef(unboundedCustomRange);
  unboundedCustomRangeRef.current = unboundedCustomRange;

  /**
   * Narrow the current search to one value and re-run it.
   *
   * ONE path, shared by the facet panel, every row's field table and the detail
   * dialog. They used to be three places that would each have had to remember
   * to close the dialog, update the box AND re-run — the facet panel was the
   * only one that existed, and duplicating it is how the others would have
   * drifted into rewriting the query without running it.
   */
  const refineSearch = useCallback((fragment: string, label: string) => {
    setIsLogDetailOpen(false);
    if (unboundedCustomRangeRef.current()) {
      toast({ title: "Custom range needs a From or To", description: "Fill in at least one bound of the custom range, or pick a preset, before narrowing.", variant: "destructive" });
      return;
    }
    // Built on the query that RAN — the executed ExQL the server handed back
    // with the results (searchResults.query) — never on the Ask AI textarea,
    // which in Search mode holds nothing the bar ever compiled. Narrowing
    // used to send `| where user = "x"` alone under a "Narrowed" toast.
    const base = ranQueryRef.current.trim();
    const next = base ? `${base} | where ${fragment}` : `where ${fragment}`;
    // The narrowed query is exact ExQL: it lands in the search bar, in Search
    // mode, and runs deterministically — the model is never asked to
    // reinterpret a pivot the analyst clicked.
    setExqlText(next);
    setSearchMode("search");
    // Q-R04: the narrowed run keeps the EXECUTED run's window, filters and scope
    // (resultFieldsRef) — not whatever the controls were changed to since, which
    // silently re-scoped the narrowing. Only before any result: the builder.
    const ranFields = resultFieldsRef.current;
    const fields: SearchRunFields = ranFields ? { ...ranFields, query: next, broadenToRawEvidence: undefined, executionMode: "deterministic" } : { ...searchFieldsRef.current(next), executionMode: "deterministic" };
    searchMutation.mutate(fields);
    lastRunRef.current = next;
    // CC-05/M-101-05: the full receipt (filters + tenant scope), not just
    // query/range/case/mode — the same shape every other search-triggering
    // control now writes, via the shared pure transform (this callback reads
    // case through a ref to stay stable, so it can't close over rememberRun).
    syncQueueUrl(encodeQueueState(searchRunToQueueState(fields, fromCaseIdRef.current ?? "", "search"), LOG_SEARCH_SPEC));
    toast({ title: "Narrowed", description: label });
  }, [searchMutation.mutate, toast]);

  /** Recompute the ExQL box's type-ahead suggestions from its live cursor position. */
  const updateExqlSuggestions = useCallback((value: string, cursorPos: number) => {
    const local = getSearchSuggestions(value, cursorPos);
    exqlLocalSuggestionsRef.current = local;
    setExqlValueCtx(valueContextAt(value, cursorPos));
    setExqlSuggestions(local);
    setExqlSuggestionIndex(0);
  }, []);
  // Seen names first (what the analyst is most likely reaching for), then the
  // field completions for the same word.
  useEffect(() => {
    if (!exqlValueCtx) return;
    const seen = seenNameSuggestions(exqlValueCtx, exqlSeenNames);
    setExqlSuggestions([...seen, ...exqlLocalSuggestionsRef.current]);
  }, [exqlSeenNames, exqlValueCtx]);

  /** Accept one suggestion: rewrite exqlText, close the list, keep typing from the new cursor. */
  const applyExqlSuggestion = useCallback((suggestion: SearchSuggestion) => {
    setExqlText((prev) => {
      const { text, cursorPos } = applySearchSuggestion(prev, suggestion);
      requestAnimationFrame(() => {
        const el = exqlTextareaRef.current;
        if (el) { el.focus(); el.setSelectionRange(cursorPos, cursorPos); }
      });
      return text;
    });
    setExqlSuggestions([]);
    setExqlValueCtx(null);
  }, []);

  // Per-result stats, computed once per result set instead of on every
  // keystroke in the search box.
  const resultStats = useMemo(() => {
    const logs = searchResults?.logs ?? [];
    return {
      // R06: the SAME count the Risk Level was decided from (server buildThreatAnalysis),
      // not a second rule (threat score > 70) that read HIGH beside a zero counter.
      highRisk: searchResults?.threatAnalysis?.highSeverityEvents ?? logs.filter(log => log.level === "error" || (log as any).severity === "critical" || (log.threatScore != null && Number(log.threatScore) >= 7)).length,
      sources: new Set(logs.map(log => log.source)).size,
    };
  }, [searchResults]);

  // Phase 3 of the search UX simplification: the "how did this run" / "how
  // trustworthy is this" / "what got ignored" signals used to be up to three
  // independently bordered, independently colored boxes stacked with their
  // own padding — a result could show an AI-origin box AND an
  // unverified-zero box AND a warnings box, three borders deep, before a
  // single result row rendered. They now share one strip: the tone (and
  // therefore the one border/background) is the MOST severe signal present,
  // and every signal that applies renders as a row inside it, divided by a
  // hairline rather than its own box. Each row keeps its original condition,
  // text and data-testid — this only changes what wraps them.
  const resultStripTone: "red" | "amber" | "blue" | "emerald" | null = !searchResults ? null
    : searchResults.reliability === "unverified-zero" || searchResults.reliability === "partial" ? "red"
    : (searchResults.warnings && searchResults.warnings.length > 0) || (searchResults.queryOrigin === "heuristic" && searchResults.naturalLanguage && searchResults.aiFallbackReason !== "deterministic-mode") ? "amber"
    // The Search tab translating prose with its built-in rules is the tab's
    // own promise ("never a model"), not a degradation — informational, not amber.
    : searchResults.hotStoreFallback || searchResults.queryOrigin === "ai" || searchResults.queryOrigin === "learned-cache" || (searchResults.queryOrigin === "heuristic" && searchResults.naturalLanguage) ? "blue"
    : !searchResults.naturalLanguage ? "emerald"
    : null;
  const resultStripToneClass: Record<"red" | "amber" | "blue" | "emerald", string> = {
    red: "border-2 border-red-400 dark:border-red-800 bg-red-50 dark:bg-red-950/40",
    amber: "border border-amber-200 dark:border-amber-900 bg-amber-50 dark:bg-amber-950/40",
    blue: "border border-blue-200 dark:border-blue-900 bg-blue-50 dark:bg-blue-950/40",
    emerald: "border border-emerald-200 dark:border-emerald-900 bg-emerald-50 dark:bg-emerald-950/40",
  };

  // HNA-002 (New-Analyst Log Search Assessment, 2026-10-01): aiSummary and
  // threatAnalysis are ALWAYS produced by buildSearchSummary/buildThreatAnalysis
  // (server/searchFacets.ts, server/routes.ts) — deterministic rules over the
  // result rows, never a model call with its own identity and timestamp. A card
  // titled "AI Analysis Summary" on every result therefore claimed AI judgment
  // the page never performed. The title now follows the same provenance the
  // strip above already shows the analyst: exact input ran verbatim
  // (Deterministic), natural-language input ran through rule-based scoring
  // (Heuristic) — there is no third, model-backed case to title for yet.
  const summaryProvenance: { title: string; blurb: string } = !searchResults?.naturalLanguage
    ? { title: "Deterministic Result Summary", blurb: "Rule-based summary of this exact query's results — no AI model involved." }
    : { title: "Heuristic Summary", blurb: "Rule-based risk labels and recommendations generated from the result set, not a model's judgment." };

  const sampleQueries = [
    "Show me failed login attempts from external IPs",
    "Find suspicious network traffic and IDS alerts", 
    "Search for SQL injection and web application attacks",
    "Show me all firewall blocks and proxy denials",
    "Find Windows security events and authentication failures",
    "Search for malware detections and endpoint threats",
    "Show me phishing emails and suspicious attachments",
    "Find VPN anomalies and impossible travel events",
    "Search for cloud security incidents and API abuse",
    "Show me correlation events and multi-stage attacks",
    "Find high threat score events above 90",
    "Search for data exfiltration and DLP violations"
  ];

  return (
    <RoleGuard minimum="analyst" fallback="page">
      <div>
        {!embedded && <SIEMNavigation
          title="Log Search"
          icon={Search}
          backTo="/"
        />}

        <PageContainer>
          {isSuperAdmin && tenantsError && (
            <div className="mb-4 bg-red-900/20 border border-red-500/30 rounded-lg p-4 text-red-400">
              Failed to load tenant list. Please refresh the page.
            </div>
          )}
          {fromCaseId && (
            <div className="mb-4 rounded-lg border border-blue-500/30 bg-blue-500/5 px-4 py-2 text-sm flex items-center gap-2 flex-wrap" data-testid="banner-from-case">
              <Paperclip className="h-4 w-4 text-blue-400 shrink-0" />
              <span>
                Searching from case <span className="font-medium">{fromCase.data?.title ?? fromCaseId}</span> — open any result and
                <span className="font-medium"> Attach to case</span> saves it as evidence.
              </span>
              <Link href={`/cases/${fromCaseId}`} className="ml-auto text-xs underline text-blue-400 hover:text-blue-300" data-testid="link-back-to-case">
                Back to the case
              </Link>
            </div>
          )}
          {/* Search Interface */}
          <Card className={formFolded ? "mb-4" : "mb-8"} data-testid="search-form" data-folded={formFolded ? "yes" : "no"}>
            <CardHeader className={formFolded ? "pb-2" : undefined}>
              <CardTitle className="flex items-center gap-2">
                <Search className="h-5 w-5" />
                Log Search
              </CardTitle>
              <CardDescription className={fold}>
                {aiAvailable
                  ? "One search bar — exact ExQL syntax, never a model — with quick filters built in below it. Flip to Ask AI to describe what you're looking for in plain English instead; it always shows you the query it ran."
                  : "One search bar — exact ExQL syntax, with quick filters built in below it. Never involves a model."}
              </CardDescription>
              {/* Mode selector (V72 UX revamp; Phase 2 collapsed Filters+ExQL
                  into one search bar — two tabs now, not three, and the
                  quick-filter fields below the bar are no longer hidden
                  behind a tab of their own). Search (exact, no model) is the
                  default. Ask AI itself only renders once a model is actually
                  reachable for this tenant/user (useAiSearchAvailable) — it
                  used to always show and fail quietly per-search instead. */}
              <div className="flex gap-2 pt-2" role="tablist" aria-label="Search mode" data-testid="search-mode-tabs">
                <Button role="tab" aria-selected={searchMode === "search"} variant={searchMode === "search" ? "default" : "outline"} size="sm" onClick={() => setSearchMode("search")} data-testid="mode-search">
                  Search
                  <span className="ml-1.5 text-xs opacity-70">exact, never a model</span>
                </Button>
                {aiAvailable && (
                  <Button role="tab" aria-selected={searchMode === "ai"} variant={searchMode === "ai" ? "default" : "outline"} size="sm" onClick={() => setSearchMode("ai")} data-testid="mode-ai">
                    <Brain className="h-3.5 w-3.5 mr-1" />
                    Ask AI
                    <span className="ml-1.5 text-xs opacity-70">interpreted</span>
                  </Button>
                )}
              </div>
            </CardHeader>

            <CardContent className="space-y-6">
              {/* ── Search mode: the search bar, exact query language, with the
                  quick-filter fields always shown beside it — collapsing what
                  used to be two separate tabs (Filters, ExQL) into one, so an
                  analyst who doesn't know the syntax never has to go looking
                  for the fields that don't require it. An empty bar falls
                  back to whatever the fields compile to; a non-empty bar runs
                  verbatim, exactly as typed. ── */}
              {searchMode === "search" && (
                <div className="space-y-4" data-testid="search-mode">
                <div className="space-y-2" data-testid="exql-mode">
                  <div className="flex items-center justify-between">
                    <label className="text-sm font-medium" htmlFor="exql-input">Search</label>
                    <a href="/exql" className="text-xs text-primary hover:underline">Open the full ExQL Explorer (syntax help, templates) →</a>
                  </div>
                  <div className="relative">
                  <Textarea
                    id="exql-input"
                    ref={exqlTextareaRef}
                    placeholder={'logs sourceIp:198.51.100.44 last 24h | head 50'}
                    value={exqlText}
                    onChange={(e) => {
                      const value = e.target.value;
                      setExqlText(value);
                      updateExqlSuggestions(value, e.target.selectionStart ?? value.length);
                    }}
                    onSelect={(e) => {
                      const el = e.currentTarget;
                      updateExqlSuggestions(el.value, el.selectionStart ?? el.value.length);
                    }}
                    onBlur={() => { setExqlSuggestions([]); setExqlValueCtx(null); }}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) { handleSearch(); return; }
                      if (exqlSuggestions.length === 0) return;
                      if (e.key === "Tab") {
                        e.preventDefault();
                        applyExqlSuggestion(exqlSuggestions[exqlSuggestionIndex]);
                      } else if (e.key === "Enter" && !e.shiftKey) {
                        // With the dropdown open, Enter takes the highlighted entry —
                        // what every type-ahead does. Ctrl/⌘+Enter still runs.
                        e.preventDefault();
                        applyExqlSuggestion(exqlSuggestions[exqlSuggestionIndex]);
                      } else if (e.key === "ArrowDown") {
                        e.preventDefault();
                        setExqlSuggestionIndex((i) => (i + 1) % exqlSuggestions.length);
                      } else if (e.key === "ArrowUp") {
                        e.preventDefault();
                        setExqlSuggestionIndex((i) => (i - 1 + exqlSuggestions.length) % exqlSuggestions.length);
                      } else if (e.key === "Escape") {
                        e.preventDefault();
                        setExqlSuggestions([]);
                        setExqlValueCtx(null);
                      }
                    }}
                    maxLength={EXQL_MAX_QUERY_CHARS}
                    className={`${formFolded ? "min-h-[44px] h-[44px]" : "min-h-[80px]"} font-mono text-sm`}
                  />
                  {exqlSuggestions.length > 0 && (
                    <div
                      className="absolute left-0 right-0 top-full z-50 mt-1 max-h-72 overflow-auto rounded-md border bg-popover p-1 text-popover-foreground shadow-md"
                      data-testid="exql-suggestions"
                      role="listbox"
                    >
                      {exqlSuggestions.map((s, i) => (
                        <button
                          key={`${s.kind}-${s.label}-${i}`}
                          type="button"
                          role="option"
                          aria-selected={i === exqlSuggestionIndex}
                          data-testid={`exql-suggestion-${s.kind}`}
                          className={`flex w-full items-center justify-between gap-3 rounded-sm px-2 py-1 text-left text-sm transition-colors ${i === exqlSuggestionIndex ? "bg-accent text-accent-foreground" : "hover:bg-accent/60"}`}
                          onMouseDown={(e) => { e.preventDefault(); applyExqlSuggestion(s); }}
                        >
                          <span className="truncate font-mono">{s.kind === "colon-fix" ? `→ ${s.label}` : s.label}</span>
                          <span className="shrink-0 text-xs text-muted-foreground">
                            {s.detail ?? (s.kind === "colon-fix" ? "fix the field" : "field")}
                          </span>
                        </button>
                      ))}
                      <div className="mt-1 border-t px-2 pt-1 text-[11px] text-muted-foreground">↑ ↓ to move · Tab or Enter to accept · Esc to close</div>
                    </div>
                  )}
                  </div>
                  <p className={`text-xs text-muted-foreground ${fold}`}>Runs exactly what you type ({RUN_KEY_HINT}). Shortcuts like <code>sourceIp:</code>, <code>level:warn</code>, <code>"quoted text"</code>, <code>last 24h</code>; pipes like <code>| where</code>, <code>| count by</code>, <code>| head N</code>.</p>
                  {/* Team saved searches, runnable from Search mode: each stores the
                      executed ExQL, so a click puts it in the bar and runs it on the
                      range it carries. They used to be reachable only from the Ask AI
                      box, where a click filled the box and ran nothing. */}
                  {teamSavedSearches.length > 0 && (
                    <div className="flex flex-wrap items-center gap-1.5" data-testid="team-saved-searches">
                      <span className="text-xs text-muted-foreground">Team saved searches:</span>
                      {teamSavedSearches.slice(0, 12).map((saved) => (
                        <Badge
                          key={saved.id}
                          variant="secondary"
                          className="cursor-pointer hover:bg-primary/20"
                          title={`${saved.description || "Team saved search"} — click to run: ${saved.query}`}
                          data-testid={`team-saved-run-${saved.id}`}
                          onClick={() => runSavedSearch(saved.query)}
                        >
                          <FileText className="h-3 w-3 mr-1" />
                          {saved.name}
                        </Badge>
                      ))}
                      <Link href="/saved-searches" className="text-xs underline text-muted-foreground">all saved searches</Link>
                    </div>
                  )}
                </div>

                {/* Quick filters — always shown beside the bar, not behind a
                    tab of their own. They build a query when the bar above is
                    empty; the bar is authoritative the moment it has text. */}
                <div className={`space-y-3 border-t pt-4 ${fold}`} data-testid="filters-mode">
                  {/* The bar wins the moment it has text. The fields used to stay
                      filled and looking live beside a result they had no part in. */}
                  {!quickApplied && (
                    <div className="flex flex-wrap items-center gap-2 text-xs text-amber-700 dark:text-amber-400" data-testid="quick-filters-not-applied">
                      <span><span className="font-medium">Quick filters not applied</span> — the search bar has a query, and it runs as written.</span>
                      <Button type="button" variant="outline" size="sm" className="h-6 px-2 text-xs" onClick={() => setExqlText("")} data-testid="button-use-quick-filters">Clear the bar to use them</Button>
                    </div>
                  )}
                  <div className={`grid gap-3 md:grid-cols-2 xl:grid-cols-4 ${quickApplied ? "" : "opacity-50"}`} data-testid="quick-filters-grid" data-applied={quickApplied ? "yes" : "no"}>
                    <div className="space-y-1">
                      <label className="text-sm font-medium" htmlFor="f-host">Host</label>
                      {/* Drops down the hosts this tenant has seen as you type. */}
                      <SeenNameInput kind="host" id="f-host" placeholder="e.g. fin-db-07" value={fHost} onChange={setFHost} onSubmit={handleSearch} testId="filter-host" />
                    </div>
                    <div className="space-y-1">
                      <label className="text-sm font-medium" htmlFor="f-source-ip">Source IP</label>
                      <Input id="f-source-ip" placeholder="e.g. 198.51.100.44" value={fSourceIp} onChange={(e) => setFSourceIp(e.target.value)} onKeyDown={(e) => e.key === "Enter" && handleSearch()} data-testid="filter-source-ip" />
                    </div>
                    <div className="space-y-1">
                      <label className="text-sm font-medium" htmlFor="f-text">Message contains</label>
                      <Input id="f-text" placeholder='e.g. Failed password' value={fText} onChange={(e) => setFText(e.target.value)} onKeyDown={(e) => e.key === "Enter" && handleSearch()} data-testid="filter-text" />
                    </div>
                    <div className="space-y-1">
                      <label className="text-sm font-medium" htmlFor="f-user">User</label>
                      <SeenNameInput kind="user" id="f-user" placeholder="e.g. admin" value={fUser} onChange={setFUser} onSubmit={handleSearch} testId="filter-user" />
                    </div>
                    <div className="space-y-1">
                      <span className="text-sm font-medium" id="f-outcome-label">Outcome</span>
                      {/* What the event says happened. "Failed password" as a phrase finds the
                          lines that contain it — not every sign-in that failed. */}
                      <div className="flex gap-1" role="group" aria-labelledby="f-outcome-label">
                        {(["any", "failure", "success"] as const).map((o) => (
                          <Button key={o} type="button" size="sm" variant={fOutcome === o ? "default" : "outline"} className="h-9 px-3 text-xs capitalize" aria-pressed={fOutcome === o} onClick={() => setFOutcome(o)} data-testid={`filter-outcome-${o}`}>{o}</Button>
                        ))}
                      </div>
                    </div>
                  </div>
                  <p className="text-xs text-muted-foreground">
                    Quick filters — used only when the search bar above is empty. Host and User drop down the names this tenant's logs have carried as you type. Level, category, source and time range apply from the controls below regardless. Stored level values are canonical: <code>error</code>, <code>warn</code>, <code>info</code>, <code>debug</code> (a device's "warning" is stored as <code>warn</code>). None of this calls a model.
                  </p>
                </div>
                </div>
              )}

              {/* ── Ask AI mode: interpreted — the generated query is always shown ── */}
              {searchMode === "ai" && aiAvailable && (
              <div className="space-y-2 relative">
                <div className="flex items-center justify-between">
                  <label className="text-sm font-medium">Search Query</label>
                  <div className="flex gap-2">
                    <Button 
                      variant="ghost" 
                      size="sm" 
                      onClick={() => setShowSuggestions(!showSuggestions)}
                      className="text-xs"
                    >
                      <Brain className="h-3 w-3 mr-1" />
                      {showSuggestions ? "Hide" : "Show"} Suggestions
                    </Button>
                    {/* Save Search lives in the results header now: it stores
                        the EXECUTED ExQL (window and filters included), which
                        only exists once a search has run. Saving the English
                        question from here fed the scheduler prose as ExQL. */}
                  </div>
                </div>
                <Textarea
                  placeholder="e.g., Show me failed login attempts from external IPs in the last hour"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  onFocus={() => !searchQuery && setShowSuggestions(true)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) {
                      handleSearch();
                    }
                  }}
                  maxLength={EXQL_MAX_QUERY_CHARS}
                  className="min-h-[80px]"
                />
              
                {/* Query Suggestions Panel */}
                {showSuggestions && (
                  <Card className="absolute top-full left-0 right-0 z-50 mt-1 max-h-[400px] overflow-y-auto shadow-lg">
                    <CardContent className="p-4">
                      {/* Recent Searches */}
                      {queryHistory.length > 0 && (
                        <div className="mb-4">
                          <p className="text-xs font-medium text-muted-foreground mb-2">Recent Searches</p>
                          <div className="flex flex-wrap gap-2">
                            {queryHistory.slice(0, 5).map((query, idx) => (
                              <Badge
                                key={`hist-${idx}-${query.slice(0, 20)}`}
                                variant="outline"
                                className="cursor-pointer hover:bg-primary/10"
                                onClick={() => {
                                  setSearchQuery(query);
                                  setShowSuggestions(false);
                                }}
                              >
                                <Clock className="h-3 w-3 mr-1" />
                                {query.substring(0, 40)}{query.length > 40 ? "..." : ""}
                              </Badge>
                            ))}
                          </div>
                        </div>
                      )}
                    
                      {/* Saved Searches — team (server-backed, tenant-wide) first,
                          then any legacy browser-local ones with a migrate action. */}
                      {(teamSavedSearches.length > 0 || savedSearches.length > 0) && (
                        <div className="mb-4">
                          <p className="text-xs font-medium text-muted-foreground mb-2">Saved Searches</p>
                          <div className="flex flex-wrap gap-2">
                            {teamSavedSearches.map((saved) => (
                              <Badge
                                key={saved.id}
                                variant="secondary"
                                className="cursor-pointer hover:bg-primary/20"
                                title={saved.inherited ? `Inherited from ${saved.inheritedFrom ?? "the parent tenant"} — runs here over this tenant's events` : saved.description || "Team saved search"}
                                data-testid={`team-saved-${saved.id}`}
                                data-inherited={saved.inherited ? "true" : undefined}
                                onClick={() => {
                                  setShowSuggestions(false);
                                  runSavedSearch(saved.query);
                                }}
                              >
                                <FileText className="h-3 w-3 mr-1" />
                                {saved.name}{saved.inherited ? <span className="ml-1 text-[10px] text-sky-600 dark:text-sky-400">· inherited</span> : null}
                              </Badge>
                            ))}
                            {savedSearches.map((saved, idx) => (
                              <Badge
                                key={`local-${saved.name ?? idx}`}
                                variant="outline"
                                className="cursor-pointer hover:bg-primary/10 border-dashed"
                                title="Saved in this browser only — click the arrow to move it to the team store"
                                onClick={() => {
                                  loadSavedSearch(saved);
                                  setShowSuggestions(false);
                                }}
                              >
                                <FileText className="h-3 w-3 mr-1 opacity-60" />
                                {saved.name}
                                <button
                                  className="ml-1 hover:text-blue-500"
                                  aria-label={`Move "${saved.name}" to team saved searches`}
                                  onClick={(e) => { e.stopPropagation(); void migrateLocalSearch(saved); }}
                                >
                                  ↗
                                </button>
                              </Badge>
                            ))}
                          </div>
                        </div>
                      )}
                    
                      {/* Category Suggestions */}
                      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                        {querySuggestions.map((category, idx) => (
                          <div key={category.category ?? idx}>
                            <p className="text-xs font-medium text-muted-foreground mb-2">{category.category}</p>
                            <div className="space-y-1">
                              {category.queries.map((query, qIdx) => (
                                <button
                                  key={qIdx}
                                  className="w-full text-left text-sm p-2 rounded hover:bg-primary/10 transition-colors"
                                  onClick={() => {
                                    setSearchQuery(query);
                                    setShowSuggestions(false);
                                  }}
                                >
                                  {query}
                                </button>
                              ))}
                            </div>
                          </div>
                        ))}
                      </div>
                    </CardContent>
                  </Card>
                )}
              </div>
              )}

              {/* Filters */}
              <div className={`grid grid-cols-2 md:grid-cols-3 lg:grid-cols-5 gap-4 ${fold}`} data-testid="search-filters">
                <div className="space-y-2">
                  <label className="text-sm font-medium">Time Range</label>
                  {/* A query that states its own window runs over that window. The selector
                      went on reading "Last 24 Hours" above a search of February 2019. */}
                  {barStatesWindow && (
                    <p className="text-xs text-amber-700 dark:text-amber-400" data-testid="time-range-not-applied">Not applied — the query sets its own time range.</p>
                  )}
                  <Select value={timeRange} onValueChange={setTimeRange}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="1h">Last Hour</SelectItem>
                      <SelectItem value="24h">Last 24 Hours</SelectItem>
                      <SelectItem value="7d">Last 7 Days</SelectItem>
                      <SelectItem value="30d">Last 30 Days</SelectItem>
                      <SelectItem value="90d">Last 90 Days</SelectItem>
                      <SelectItem value="custom">Custom Range</SelectItem>
                    </SelectContent>
                  </Select>
                  {timeRange === "custom" && (
                    <div className="flex flex-col gap-1 mt-1">
                      <div className="flex items-center gap-1">
                        <label className="text-xs text-muted-foreground w-8">From</label>
                        <input
                          type="datetime-local"
                          className="flex-1 text-xs border rounded px-2 py-1 bg-background"
                          value={customStartDate}
                          onChange={e => setCustomStartDate(e.target.value)}
                        />
                      </div>
                      <div className="flex items-center gap-1">
                        <label className="text-xs text-muted-foreground w-8">To</label>
                        <input
                          type="datetime-local"
                          className="flex-1 text-xs border rounded px-2 py-1 bg-background"
                          value={customEndDate}
                          onChange={e => setCustomEndDate(e.target.value)}
                        />
                      </div>
                    </div>
                  )}
                </div>

                <div className="space-y-2">
                  <label className="text-sm font-medium">Log Level</label>
                  <Select value={logLevel} onValueChange={setLogLevel}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">All Levels</SelectItem>
                      <SelectItem value="error">Error</SelectItem>
                      <SelectItem value="warn">Warning</SelectItem>
                      <SelectItem value="info">Info</SelectItem>
                      <SelectItem value="debug">Debug</SelectItem>
                    </SelectContent>
                  </Select>
                </div>

                <div className="space-y-2">
                  <label className="text-sm font-medium">Category</label>
                  <Select value={categoryFilter} onValueChange={setCategoryFilter}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">All Categories</SelectItem>
                      <SelectItem value="authentication">Authentication</SelectItem>
                      <SelectItem value="network">Network</SelectItem>
                      <SelectItem value="malware">Malware</SelectItem>
                      <SelectItem value="web">Web Security</SelectItem>
                      <SelectItem value="system">System</SelectItem>
                      <SelectItem value="firewall">Firewall</SelectItem>
                      <SelectItem value="endpoint">Endpoint</SelectItem>
                      <SelectItem value="cloud">Cloud</SelectItem>
                    </SelectContent>
                  </Select>
                </div>

                <div className="space-y-2">
                  <label className="text-sm font-medium">Source</label>
                  <Select value={sourceFilter} onValueChange={setSourceFilter}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">All Sources</SelectItem>
                      <SelectItem value="firewall">Firewall</SelectItem>
                      <SelectItem value="ids">IDS/IPS</SelectItem>
                      <SelectItem value="endpoint">Endpoint</SelectItem>
                      <SelectItem value="active-directory">Active Directory</SelectItem>
                      <SelectItem value="proxy">Proxy</SelectItem>
                      <SelectItem value="email">Email Gateway</SelectItem>
                      <SelectItem value="cloud">Cloud Services</SelectItem>
                      <SelectItem value="database">Database</SelectItem>
                    </SelectContent>
                  </Select>
                </div>

                {/* Tenant scope — superadmin (MSSP) only. Hidden entirely for
                    single-tenant users: the old dropdown rendered for everyone
                    and silently did nothing for them. */}
                {canScopeTenants && (
                  <div className="space-y-2">
                    <label className="text-sm font-medium">Tenant Scope</label>
                    <div className="flex gap-2">
                      <Select
                        value={tenantScope}
                        onValueChange={(v: any) => setTenantScope(v)}
                      >
                        <SelectTrigger data-testid="select-tenant-scope">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="current">Current view</SelectItem>
                          {isSuperAdmin && <SelectItem value="all">All tenants</SelectItem>}
                          <SelectItem value="custom">Choose tenants…</SelectItem>
                        </SelectContent>
                      </Select>
                      {tenantScope === "custom" && (
                        // No fixed cap: the limit is the deployment's (20 per
                        // data node), read from the server that enforces it.
                        <SweepTenantPicker
                          options={scopeTenantOptions}
                          selected={selectedTenants}
                          onChange={setSelectedTenants}
                          capacity={sweepCapacity}
                        />
                      )}
                    </div>
                  </div>
                )}
              </div>

              {/* Scope context — the answer to "which customer am I searching",
                  visible before the search runs, not discovered after. */}
              <div
                className="flex items-center gap-1.5 text-xs text-muted-foreground"
                data-testid="search-scope-chip"
              >
                {isSuperAdmin && tenantScope === "all" ? (
                  <><Globe className="h-3.5 w-3.5 text-blue-500" /> Searching: <span className="font-medium text-foreground">all tenants</span></>
                ) : canScopeTenants && tenantScope === "custom" && selectedTenants.size > 0 ? (
                  <><Building2 className="h-3.5 w-3.5 text-blue-500" /> Sweeping <span className="font-medium text-foreground">{selectedTenants.size} tenant{selectedTenants.size === 1 ? "" : "s"}</span>: {Array.from(selectedTenants).slice(0, 3).map((id) => tenantNameById.get(id) ?? id).join(", ")}{selectedTenants.size > 3 ? "…" : ""}
                    {selectedTenants.size > sweepLimit && (
                      <span className="text-amber-700 dark:text-amber-400" data-testid="sweep-over-limit"> — over this deployment's {sweepLimit}-tenant sweep limit{sweepCapacity ? ` (${sweepCapacity.explanation})` : ""}; the sweep will be refused</span>
                    )}</>
                ) : aggregatedView && aggregationScope ? (
                  <><Building2 className="h-3.5 w-3.5 text-blue-500" /> Searching: <span className="font-medium text-foreground" data-testid="search-scope-aggregated">this tenant + {aggregationScope.tenants.length} aggregated</span> — one sweep, every row labelled by tenant{aggregationScope.tenants.length + 1 > sweepLimit ? `, in chunks of ${sweepLimit}` : ""}</>
                ) : canScopeTenants ? (
                  <><Building2 className="h-3.5 w-3.5" /> Searching: <span className="font-medium text-foreground">current tenant view</span> (top-bar selection)</>
                ) : (
                  <><Building2 className="h-3.5 w-3.5" /> Searching: <span className="font-medium text-foreground">your tenant</span></>
                )}
              </div>

              {/* The filters in force, on one line — and the way back to them when the form is folded. */}
              <button type="button" className="flex w-full flex-wrap items-center gap-1.5 text-left text-xs text-muted-foreground hover:text-foreground" onClick={() => setFormChoice(formFolded)}
                aria-expanded={!formFolded} data-testid="button-toggle-filters">
                <span className="font-medium">{formFolded ? "▸ Filters and options" : "▾ Hide filters and options"}</span>
                {formFolded && activeFilters.map((c) => <span key={c} className="rounded border px-1.5 py-px" data-testid="active-filter">{c}</span>)}
              </button>

              {/* Search Button */}
              <div className="flex items-center justify-between">
                <Button
                  onClick={handleSearch}
                  disabled={searchMutation.isPending}
                  className="flex items-center gap-2"
                  data-testid="button-search-logs"
                >
                  {searchMutation.isPending ? (
                    <Loader2 className="h-4 w-4 animate-spin" />
                  ) : (
                    <Search className="h-4 w-4" />
                  )}
                  {searchMutation.isPending ? "Searching..." : "Search Logs"}
                </Button>
                {searchMode === "search" && (
                  <Button type="button" variant="outline" onClick={() => { setShowSuggestions(false); runSearch(RECENT_LOGS_QUERY); }} disabled={searchMutation.isPending} data-testid="button-show-recent-logs">
                    Show recent logs
                  </Button>
                )}
              
                <div className="text-sm text-muted-foreground">
                  Press {RUN_KEY_HINT} to search
                </div>
              </div>

              {/* Exact templates: ExQL that runs as written. In exact mode the only
                  examples offered were prose that switched the page to Ask AI. */}
              {searchMode === "search" && (
                <details className={`text-sm ${fold}`} data-testid="exact-templates">
                  <summary className="cursor-pointer font-medium select-none">Example searches — exact ExQL, no AI</summary>
                  <div className="flex flex-wrap gap-2 mt-2">
                    {EXACT_TEMPLATES.map((t) => (
                      <Button key={t.label} type="button" variant="outline" size="sm" className="text-xs" title={t.query} onClick={() => setExqlText(t.query)} data-testid="exact-template">
                        {t.label}
                      </Button>
                    ))}
                  </div>
                </details>
              )}

              {/* Sample Queries — natural-language prose meant for Ask AI to
                  interpret; pointless (and confusing) with no model to read them. */}
              {aiAvailable && searchMode === "ai" && (
                <div className="space-y-2">
                  <label className="text-sm font-medium">Sample Queries</label>
                  <div className="flex flex-wrap gap-2">
                    {sampleQueries.map((query, index) => (
                      <Button
                        key={index}
                        variant="outline"
                        size="sm"
                        onClick={() => { setSearchQuery(query); setSearchMode("ai"); }}
                        className="text-xs"
                      >
                        {query}
                      </Button>
                    ))}
                  </div>
                </div>
              )}
            </CardContent>
          </Card>

          {/* Learned searches — what the AI generator has saved for this tenant */}
          {aiAvailable && learnedSearches.length > 0 && (
            <Card data-testid="learned-searches">
              <CardHeader>
                <CardTitle className="flex items-center justify-between gap-2">
                  <span className="flex items-center gap-2">
                    <Sparkles className="h-5 w-5" />
                    Learned Searches
                    <Badge variant="secondary">{learnedSearches.length}</Badge>
                  </span>
                  <Button
                    variant="ghost"
                    size="sm"
                    className="text-red-600 hover:text-red-700"
                    onClick={() => { if (confirm(`Clear all ${learnedSearches.length} learned searches for this tenant? This cannot be undone.`)) clearLearnedMutation.mutate(); }}
                    disabled={clearLearnedMutation.isPending}
                    data-testid="clear-learned"
                  >
                    <Trash2 className="h-4 w-4 mr-1" /> Clear all
                  </Button>
                </CardTitle>
              </CardHeader>
              <CardContent className="space-y-2">
                <p className="text-xs text-muted-foreground">
                  Natural-language searches the AI has translated to ExQL for your team.
                  Click one to reuse it, or remove ones that translated poorly.
                </p>
                {learnedSearches.map((ls) => (
                  <div key={ls.id} className="flex items-start justify-between gap-3 rounded-md border p-2 text-sm" data-testid="learned-row">
                    <button
                      type="button"
                      className="text-left flex-1 min-w-0 hover:underline"
                      onClick={() => setSearchQuery(ls.naturalQuery)}
                      title="Reuse this search"
                    >
                      <div className="font-medium text-foreground truncate">{ls.naturalQuery}</div>
                      <code className="font-mono text-xs text-blue-700 dark:text-blue-300 break-all">{ls.exql}</code>
                    </button>
                    <div className="flex items-center gap-2 shrink-0">
                      <Badge variant="outline" className="text-xs" title="Times used">{ls.uses}×</Badge>
                      <Button
                        variant="ghost"
                        size="icon"
                        className="h-7 w-7 text-red-600 hover:text-red-700"
                        onClick={() => deleteLearnedMutation.mutate(ls.id)}
                        disabled={deleteLearnedMutation.isPending}
                        data-testid="delete-learned"
                        aria-label="Delete learned search"
                      >
                        <Trash2 className="h-4 w-4" />
                      </Button>
                    </div>
                  </div>
                ))}
              </CardContent>
            </Card>
          )}

          {/* Search Results */}
          {searchResults && (
            <div className="space-y-6">
              {/* Result-status strip (Phase 3 of the search UX simplification):
                  one container whose border/background is the most severe
                  signal present, holding every applicable row below,
                  hairline-divided instead of each in its own box. Every row
                  keeps the exact condition, text and data-testid it always
                  had — resultStripTone (computed above, next to resultStats)
                  decides only the wrapper. */}
              {resultStripTone && (
                <div className={`rounded-md divide-y divide-black/10 dark:divide-white/10 ${resultStripToneClass[resultStripTone]}`} data-testid="result-status-strip">
                  {/* How the query was resolved — show the ExQL the engine actually
                      ran when the AI (or a learned cache hit) translated the input. */}
                  {(searchResults.queryOrigin === "ai" || searchResults.queryOrigin === "learned-cache") && (
                    <div className="px-4 py-3" data-testid="ai-query-banner">
                      <div className="flex items-start gap-2">
                        <Brain className="h-4 w-4 mt-0.5 text-blue-600 dark:text-blue-400 shrink-0" />
                        <div className="text-sm">
                          <span className="text-foreground/80">
                            {searchResults.queryOrigin === "learned-cache"
                              ? "Matched a previously learned search — ran ExQL:"
                              : "AI interpreted your search as ExQL:"}
                          </span>{" "}
                          <code className="font-mono text-blue-800 dark:text-blue-300 break-all">{searchResults.query}</code>
                          {searchResults.aiCorrected && (
                            <Badge variant="outline" className="ml-2 text-amber-700 border-amber-300">self-corrected</Badge>
                          )}
                          {/* Cross-mode handoff: the interpreted query becomes an editable
                              exact query in one click — the analyst can verify or refine
                              without retyping (V72 UX revamp). */}
                          <Button
                            variant="ghost"
                            size="sm"
                            className="ml-2 h-6 text-xs"
                            data-testid="edit-as-exql"
                            onClick={() => { setExqlText(searchResults.query); setSearchMode("search"); window.scrollTo({ top: 0, behavior: "smooth" }); }}
                          >
                            Edit as ExQL
                          </Button>
                        </div>
                      </div>
                    </div>
                  )}

                  {/* V72-AI-001: an AGGREGATE query returned zero while matching raw
                      evidence exists — a query fault, never a "no results / low risk"
                      conclusion. Rendered as loudly as an error, with the evidence
                      attached below in place of the empty result. */}
                  {searchResults.reliability === "unverified-zero" && (
                    <div className="px-4 py-3" data-testid="unverified-zero-banner">
                      <div className="flex items-start gap-2">
                        <AlertTriangle className="h-5 w-5 mt-0.5 text-red-600 dark:text-red-400 shrink-0" />
                        <div className="text-sm space-y-1">
                          {searchResults.sweep ? (
                            // H-101-01: a sweep's unverified-zero state is derived from
                            // its PER-TENANT receipts — there is no single top-level
                            // evidence count to quote, so this must point at the
                            // amber-marked tenant badges instead of guessing a number.
                            <p className="font-semibold text-red-800 dark:text-red-300">
                              One or more tenants in this sweep matched 0 events — but matching evidence exists. See the
                              amber-marked tenant(s) above (<AlertTriangle className="h-3 w-3 inline mx-0.5" />) for which ones.
                            </p>
                          ) : (
                            <p className="font-semibold text-red-800 dark:text-red-300">
                              The executed query matched 0 events — but {searchResults.aggregateFallbackEvidence?.total ?? 0} matching event(s) exist in this tenant.
                            </p>
                          )}
                          <p className="text-red-700 dark:text-red-400">
                            This zero is a <strong>query fault, not an absence of activity</strong>. Do not treat it as low risk.{" "}
                            {!searchResults.sweep && "The matching evidence is shown below; refine the query, or"}
                            <Button variant="ghost" size="sm" className="h-6 px-1.5 text-xs underline" data-testid="unverified-edit-exql"
                              onClick={() => { setExqlText(searchResults.query); setSearchMode("search"); window.scrollTo({ top: 0, behavior: "smooth" }); }}>
                              edit it as ExQL
                            </Button>.
                          </p>
                        </div>
                      </div>
                    </div>
                  )}

                  {/* M-102-04 (Differential Hotfix Assessment, 2026-10-01): a
                      sweep where at least one tenant leg THREW — never
                      actually ran — used to roll up as plain "direct"
                      reliability, the same as a clean sweep. That tenant is
                      not a zero result; it is no result at all. Rendered as
                      loudly as the unverified-zero case, pointed at the
                      red-marked (not amber) tenant badges that already show
                      the per-tenant error. */}
                  {searchResults.reliability === "partial" && (
                    <div className="px-4 py-3" data-testid="sweep-partial-banner">
                      <div className="flex items-start gap-2">
                        <AlertTriangle className="h-5 w-5 mt-0.5 text-red-600 dark:text-red-400 shrink-0" />
                        <div className="text-sm space-y-1">
                          <p className="font-semibold text-red-800 dark:text-red-300">
                            One or more tenants in this sweep could not be searched at all. See the
                            red-marked tenant(s) above for which ones and why.
                          </p>
                          <p className="text-red-700 dark:text-red-400">
                            Their counts below are <strong>not zero results — they are no result</strong>. Do not treat this sweep as complete until those tenants are retried.
                          </p>
                        </div>
                      </div>
                    </div>
                  )}

                  {/* The tenants the sweep's time budget did not reach, by name,
                      and the one action that searches exactly those — merged
                      into this view, so the sweep completes in place. */}
                  {searchResults.sweep && (
                    <SweepNotSearchedPanel
                      notSearched={searchResults.notSearchedTenants ?? []}
                      total={(searchResults.tenantCounts ?? []).length}
                      onSearchRemaining={searchRemainingTenants}
                      pending={searchMutation.isPending}
                    />
                  )}

                  {/* Exact-mode receipt: input was ExQL (typed or compiled from the
                      Filters form) and ran verbatim — no model, no interpretation.
                      The complement of the AI banner above, so every result answers
                      "how did this run?" (V72 UX revamp). */}
                  {!searchResults.naturalLanguage && (
                    <div className="px-4 py-3 text-sm" data-testid="exact-query-banner">
                      <span className="text-emerald-800 dark:text-emerald-300 font-medium">Exact search</span>
                      <span className="text-muted-foreground"> — ran verbatim, no model involved: </span>
                      <code className="font-mono break-all">{searchResults.query}</code>
                    </div>
                  )}

                  {/* The window that was searched — from the server's parse of the query
                      that ran, not from the selector, which a query's own dates override. */}
                  {searchResults.window?.since && (
                    <div className="px-4 pb-3 text-xs text-muted-foreground" data-testid="searched-window">
                      Searched <span className="font-medium text-foreground">{formatDateTime(searchResults.window.since)}</span> to{" "}
                      <span className="font-medium text-foreground">{searchResults.window.until ? formatDateTime(searchResults.window.until) : "now"}</span>
                    </div>
                  )}

                  {/* Natural-language input ran through the built-in translator, not a
                      model. Say WHY (v12 audit transparency gap; reasons added 2026-10-08):
                      the one sentence this used to show — "configure an AI model" — was
                      also shown to an analyst whose configured model had just answered
                      with a query the server refused, and to the Search tab, whose
                      whole promise is that it never calls a model. */}
                  {searchResults.queryOrigin === "heuristic" && searchResults.naturalLanguage && (
                    <div className="px-4 py-3" data-testid="ai-unavailable-banner" data-fallback-reason={searchResults.aiFallbackReason ?? "model-unavailable"}>
                      <div className="flex items-start gap-2">
                        <Brain className={`h-4 w-4 mt-0.5 shrink-0 ${searchResults.aiFallbackReason === "deterministic-mode" ? "text-blue-600 dark:text-blue-400" : "text-amber-600 dark:text-amber-400"}`} />
                        <div className="text-sm text-foreground/80">
                          {searchResults.aiFallbackReason === "model-rejected" ? (
                            <>
                              The AI model answered, but its query was rejected after one correction
                              {searchResults.aiRejectedBecause?.length ? <> ({searchResults.aiRejectedBecause.join(" ")})</> : <> — invalid ExQL, or it misread something you named</>}
                              {" "}— so the built-in translator ran instead. Ran ExQL:{" "}
                            </>
                          ) : searchResults.aiFallbackReason === "deterministic-mode" ? (
                            <>
                              Search mode never calls a model: this question was translated by the built-in rules. Switch to{" "}
                              <span className="font-medium">Ask AI</span> for a model's interpretation. Ran ExQL:{" "}
                            </>
                          ) : (
                            <>
                              AI model unavailable — used keyword search. Configure an AI model in{" "}
                              <span className="font-medium">Settings → AI Models</span> for smarter natural-language queries. Ran ExQL:{" "}
                            </>
                          )}
                          <code className={`font-mono break-all ${searchResults.aiFallbackReason === "deterministic-mode" ? "text-blue-800 dark:text-blue-300" : "text-amber-800 dark:text-amber-300"}`}>{searchResults.query}</code>
                        </div>
                      </div>
                    </div>
                  )}

                  {/* Deterministic fallback as a RESULT MODE, not a footnote.
                      These rows did not come from the query above them; saying so
                      once, prominently, is what stops "0 direct matches" and three
                      rendered rows reading as a contradiction. */}
                  {/* EXSIEM-110-R03: an exact zero stays an exact zero. Broadening to
                      text-only evidence is the analyst's choice, and its rows come
                      back under the evidence-fallback banner below, never as the
                      query's own answer. */}
                  {!searchResults.hotStoreFallback && searchResults.broadenAvailable && searchResults.broadenAvailable.total > 0 && (
                    <div className="px-4 py-3 flex flex-wrap items-center gap-2 text-sm" data-testid="broaden-offer">
                      <span className="text-foreground/80">
                        Exact zero for the executed query. {searchResults.broadenAvailable.total} event(s) mention{" "}
                        {searchResults.broadenAvailable.terms.map((t) => `"${t}"`).join(", ")} only as text.
                      </span>
                      <Button size="sm" variant="outline" data-testid="button-broaden-raw-evidence"
                        disabled={searchMutation.isPending || !resultFieldsRef.current}
                        onClick={() => { const ran = resultFieldsRef.current; if (ran) searchMutation.mutate({ ...ran, broadenToRawEvidence: true }); }}>
                        Broaden to raw evidence
                      </Button>
                    </div>
                  )}
                  {searchResults.hotStoreFallback && (
                    <div className="px-4 py-3" data-testid="evidence-fallback-banner">
                      <div className="flex items-start gap-2">
                        <Database className="h-4 w-4 mt-0.5 text-blue-600 dark:text-blue-400 shrink-0" />
                        <div className="text-sm text-foreground/80 space-y-1">
                          <div className="font-medium text-blue-900 dark:text-blue-200">
                            Evidence-store results — the executed query matched 0 events directly
                          </div>
                          {searchResults.sweep ? (
                            // H-101-01: a sweep spans tenants, and only SOME of them may
                            // have needed the fallback — "this tenant" and "the {total}
                            // record(s) below" would both be false here. Point at the
                            // per-tenant receipts (the amber-marked badges above) instead
                            // of asserting a blanket claim the response can't back up.
                            <div>
                              One or more tenants in this sweep matched 0 events directly with{" "}
                              <code className="font-mono break-all">{searchResults.query}</code>{" "}
                              and served evidence-store matches instead. See the amber-marked tenant(s) above
                              (<AlertTriangle className="h-3 w-3 inline mx-0.5" />) for which ones, and why.
                            </div>
                          ) : (
                            <div>
                              The {searchResults.totalCount} record(s) below are keyword matches from this tenant's relational
                              evidence store, shown because{" "}
                              <code className="font-mono break-all">{searchResults.query}</code>{" "}
                              returned nothing.{" "}
                              {searchResults.fallbackReason === "indexing-lag"
                                ? "Accepted events are still queued for indexing, so the search tier is behind — retrying shortly should return them from the query itself."
                                : "Those events are indexed and searchable, so this is not indexing lag — the query is what has to change. Search the exact term in quotes, or use logs | search \"<term>\"."}
                            </div>
                          )}
                        </div>
                      </div>
                    </div>
                  )}

                  {/* Non-fatal validation warnings — unknown command/field the
                      engine ignored (so the analyst knows a typo did nothing). */}
                  {searchResults.warnings && searchResults.warnings.length > 0 && (
                    <div className="px-4 py-3" data-testid="exql-warnings">
                      <div className="flex items-start gap-2">
                        <AlertTriangle className="h-4 w-4 mt-0.5 text-amber-600 dark:text-amber-400 shrink-0" />
                        <div className="text-sm space-y-1">
                          {searchResults.warnings.map((w, i) => (
                            <div key={i} className="text-amber-800 dark:text-amber-300">{w}</div>
                          ))}
                        </div>
                      </div>
                    </div>
                  )}
                </div>
              )}

              {/* Result summary — titled and labeled by provenance (HNA-002,
                  New-Analyst Log Search Assessment, 2026-10-01); see
                  summaryProvenance above for why. */}
              <Card data-testid="result-summary" data-open={summaryOpen ? "yes" : "no"}>
                <CardHeader className={summaryOpen ? undefined : "py-3"}>
                  <CardTitle className={`flex items-center gap-2 ${summaryOpen ? "" : "text-sm"}`}>
                    <Shield className={summaryOpen ? "h-5 w-5" : "h-4 w-4 shrink-0"} />
                    <span className="shrink-0">{summaryProvenance.title}</span>
                    {/* Folded: the summary's own sentence on one line, and the risk level; the rest is a click away. */}
                    {!summaryOpen && (
                      <>
                        <span className="min-w-0 flex-1 truncate font-normal normal-case text-muted-foreground" title={searchResults.aiSummary ?? ""} data-testid="text-summary-line">{searchResults.aiSummary}</span>
                        <Badge variant="outline" className={`shrink-0 ${getThreatLevelColor(searchResults.threatAnalysis?.riskLevel ?? "")}`}>{searchResults.threatAnalysis?.riskLevel ?? "unknown"}</Badge>
                      </>
                    )}
                    <Button type="button" variant="ghost" size="sm" className="ml-auto h-7 shrink-0 px-2 text-xs" onClick={() => setSummaryOpen((v) => !v)} aria-expanded={summaryOpen} data-testid="button-toggle-summary">
                      {summaryOpen ? "Hide details" : "Details"}
                    </Button>
                  </CardTitle>
                </CardHeader>
                <CardContent className={`space-y-4 ${summaryOpen ? "" : "hidden"}`}>
                  <div className="prose max-w-none">
                    <p className="text-xs text-muted-foreground" data-testid="text-summary-provenance">
                      {summaryProvenance.blurb}
                    </p>
                    <p className="text-foreground/80" data-testid="text-ai-summary">
                      {searchResults.aiSummary}
                    </p>
                  </div>

                  {/* Who / where / when, before the two hundred rows. Clicking a
                      value narrows the search instead of making the analyst
                      retype it. */}
                  {/* Facets count the rows returned. Over groups that is "one of each" — not how often anything happened. */}
                  {shape.kind === "events" && <SearchFacetsPanel data={searchResults.facets} onRefine={refineSearch} />}
                
                  {/* Threat Analysis */}
                  <div className="border-t pt-4">
                    <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                      <div>
                        <h4 className="font-medium mb-2">Risk Level</h4>
                        <Badge 
                          variant="outline" 
                          className={getThreatLevelColor(searchResults.threatAnalysis?.riskLevel ?? "")}
                        >
                          {searchResults.threatAnalysis?.riskLevel ?? "unknown"}
                        </Badge>
                      </div>

                      <div>
                        <h4 className="font-medium mb-2">Suspicious Activities</h4>
                        <div className="space-y-1">
                          {(searchResults.threatAnalysis?.suspiciousActivities ?? []).map((activity, index) => (
                            <div key={index} className="text-sm text-muted-foreground">
                              • {activity}
                            </div>
                          ))}
                        </div>
                      </div>

                      <div>
                        <h4 className="font-medium mb-2">Recommendations</h4>
                        <div className="space-y-1">
                          {(searchResults.threatAnalysis?.recommendations ?? []).map((rec, index) => (
                            <div key={index} className="text-sm text-muted-foreground">
                              • {rec}
                            </div>
                          ))}
                        </div>
                      </div>
                    </div>
                  </div>
                </CardContent>
              </Card>

              {/* The multi-tier receipt (EXSIEM-109-011): a partial answer, a count
                  that is a floor, a tier that did not answer — said above the
                  numbers, not left for the analyst to guess. Sweeps carry the
                  rolled-up receipt of every tenant. */}
              <SearchCompletenessReceipt completeness={searchResults.completeness} />

              {/* Results Statistics */}
              <div className="grid grid-cols-2 md:grid-cols-4 gap-3" data-testid="result-stats">
                <Card>
                  <CardContent className="px-3 py-2">
                    <div className="flex items-center gap-2">
                      <Database className="h-4 w-4 text-blue-600" />
                      <div>
                        <p className="text-xl font-bold leading-tight" data-testid="text-total-count">
                          {searchResults.completeness?.totalIsLowerBound && !searchResults.hotStoreFallback && (
                            <span className="text-base font-medium" data-testid="text-total-count-lower-bound">at least </span>
                          )}
                          {searchResults.totalCount ?? 0}
                        </p>
                        {/* The floor is being completed (lib/pendingTotal.ts): say so, so "at least" is not read as final. */}
                        {totalCanBeCompleted(searchResults) && (
                          <p className="text-xs text-muted-foreground" data-testid="text-total-counting">counting the archive…{(searchResults as any).totalProgress ? ` ${formatNumber((searchResults as any).totalProgress.counted)} archived so far` : ""}</p>
                        )}
                        {/* A shared "Total Logs" label over a number that is
                            sometimes the query's and sometimes the evidence
                            store's is the other half of the contradiction. */}
                        <p className="text-sm text-muted-foreground">
                          {shape.kind === "groups" ? (shape.underlyingEvents != null ? `Groups · ${formatNumber(shape.underlyingEvents)} underlying events` : "Groups") : shape.kind === "rows" ? "Rows" : searchResults.hotStoreFallback ? "Evidence-Store Matches" : "Total Logs"}
                        </p>
                      </div>
                    </div>
                  </CardContent>
                </Card>
              
                <Card>
                  <CardContent className="px-3 py-2">
                    <div className="flex items-center gap-2">
                      <Clock className="h-4 w-4 text-green-600" />
                      <div>
                        <p className="text-xl font-bold leading-tight">{searchResults.executionTime}ms</p>
                        <p className="text-sm text-muted-foreground">Query Time</p>
                      </div>
                    </div>
                  </CardContent>
                </Card>
              
                <Card>
                  <CardContent className="px-3 py-2">
                    <div className="flex items-center gap-2">
                      <AlertTriangle className="h-4 w-4 text-orange-600" />
                      <div>
                        <p className="text-xl font-bold leading-tight" data-testid="text-high-severity-count">
                          {resultStats.highRisk}
                        </p>
                        <p className="text-sm text-muted-foreground" title="Events at level error, severity critical or threat score ≥ 7 — the rule the Risk Level above is decided by, over the same rows.">
                          High-Severity Events
                        </p>
                      </div>
                    </div>
                  </CardContent>
                </Card>
              
                <Card>
                  <CardContent className="px-3 py-2">
                    <div className="flex items-center gap-2">
                      <Filter className="h-4 w-4 text-purple-600" />
                      <div>
                        <p className="text-xl font-bold leading-tight">
                          {resultStats.sources}
                        </p>
                        <p className="text-sm text-muted-foreground">Sources</p>
                      </div>
                    </div>
                  </CardContent>
                </Card>
              </div>

              {/* Sweep digest: who was hit, at a glance. Clicking a tenant
                  narrows the sweep to just that customer and re-runs.
                  H-101-01: a tenant whose count came from evidence-store
                  fallback or an unverified aggregate zero gets its OWN marker
                  and tooltip here, rather than one sweep-wide banner (or
                  silence) covering for every tenant alike. */}
              {searchResults.sweep && (searchResults.tenantCounts ?? []).length > 0 && (
                <Card className="mb-4" data-testid="sweep-tenant-counts">
                  <CardContent className="py-3">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-xs font-medium text-muted-foreground mr-1">Hits by tenant:</span>
                      {(searchResults.tenantCounts ?? []).map((t) => {
                        const unverified = t.reliability === "unverified-zero";
                        const fallback = !!t.hotStoreFallback;
                        const caveat = unverified || fallback;
                        const notSearched = t.status === "not-searched";
                        const tooltip = notSearched
                          ? `${notSearchedLabel(t.notSearchedReason)} — no result, not a zero. Click to search just this tenant, or use “Search the remaining” above.`
                          : t.error
                          ? `Search failed for this tenant: ${t.error}`
                          : unverified
                            ? `Unverified: the executed query matched 0 events here, but matching evidence exists — not a verified no-match. Click to narrow and inspect.`
                            : fallback
                              ? `Evidence-store fallback: ${formatNumber(t.count)} record(s) are keyword matches, not direct query results (${t.fallbackReason === "indexing-lag" ? "indexing lag — retry shortly" : "query rewrite needed"}). Click to narrow and inspect.`
                              : `Narrow the sweep to ${t.tenantName}`;
                        return (
                          <Badge
                            key={t.tenantId}
                            variant={t.count > 0 ? "default" : "outline"}
                            className={`cursor-pointer ${notSearched ? "border-dashed border-red-500 text-red-600 dark:text-red-400" : t.error ? "border-red-500 text-red-500" : caveat ? "border-amber-500 text-amber-700 dark:text-amber-400" : t.count > 0 ? "" : "text-muted-foreground"}`}
                            title={tooltip}
                            data-testid={caveat ? `tenant-badge-caveat-${t.tenantId}` : undefined}
                            data-status={t.status}
                            onClick={() => {
                              setTenantScope("custom");
                              setSelectedTenants(new Set([t.tenantId]));
                              // CC-06/M-101-06 (Hotfix Bug Assessment, 2026-10-01): narrow with
                              // the sweep's own executed query (searchResults.query), not the
                              // live search box — which can already hold unexecuted edits, or,
                              // in Ask AI mode, the natural-language question rather than the
                              // ExQL the digest's counts actually came from.
                              runSearch(searchResults.query, { tenantIds: [t.tenantId] });
                            }}
                          >
                            {t.tenantName}: {notSearched ? "not searched" : t.error ? "error" : formatNumber(t.count)}
                            {caveat && <AlertTriangle className="h-3 w-3 ml-1 inline" />}
                          </Badge>
                        );
                      })}
                    </div>
                  </CardContent>
                </Card>
              )}

              {/* Log Entries */}
              <Card>
                <CardHeader>
                  <div className="flex items-center justify-between">
                    <CardTitle>
                      {searchResults.sweep
                        // H-101-01: a sweep's merged rows are a MIX of direct hits from
                        // some tenants and whatever happened in others — "Matching
                        // Evidence (query itself matched 0)" or "Evidence-Store Entries"
                        // would falsely describe every row below. The per-tenant caveat
                        // lives in the badges and banners above instead.
                        ? `Log Entries (${(searchResults.logs ?? []).length})`
                        : searchResults.reliability === "unverified-zero"
                        ? `Matching Evidence (query itself matched 0) (${(searchResults.logs ?? []).length})`
                        : searchResults.hotStoreFallback
                        ? `Evidence-Store Entries (${(searchResults.logs ?? []).length})`
                        : shape.kind === "groups"
                        // Groups are not log entries: "4 Log Entries" over four category counts read as four events.
                        ? `Groups (${(searchResults.logs ?? []).length})${shape.underlyingEvents != null ? ` — ${formatNumber(shape.underlyingEvents)} underlying events` : ""}`
                        : shape.kind === "rows"
                        ? `Rows (${(searchResults.logs ?? []).length}) — projected columns, not whole events`
                        : `Log Entries (${(searchResults.logs ?? []).length})`}
                    </CardTitle>
                    <div className="flex items-center gap-2">
                    {shape.kind === "events" && (
                      <div className="flex rounded-md border" role="group" aria-label="How events are listed" data-testid="entries-view">
                        <Button type="button" size="sm" variant={entriesView === "table" ? "default" : "ghost"} className="h-8 rounded-r-none px-2.5" aria-pressed={entriesView === "table"} onClick={() => setEntriesView("table")} data-testid="entries-view-table" title="One event a line; click a line for its detail">Table</Button>
                        <Button type="button" size="sm" variant={entriesView === "cards" ? "default" : "ghost"} className="h-8 rounded-l-none px-2.5" aria-pressed={entriesView === "cards"} onClick={() => setEntriesView("cards")} data-testid="entries-view-cards" title="Every parsed field of each event">Cards</Button>
                      </div>
                    )}
                    <Button
                      variant={showRaw ? "default" : "outline"}
                      size="sm"
                      onClick={() => setShowRaw(v => !v)}
                      title="Show the verbatim line each device sent, instead of the parser's summary"
                      data-testid="button-toggle-raw"
                    >
                      <FileText className="h-4 w-4 mr-2" />
                      {showRaw ? "Raw" : "Parsed"}
                    </Button>
                    {/* Save stores the EXECUTED query (searchResults.query) — the
                        window and dropdown filters are already in its text — so
                        the scheduler and "open in Log Search" run what ran here. */}
                    <Dialog>
                      <DialogTrigger asChild>
                        <Button variant="outline" size="sm" data-testid="button-save-search" title="Save the exact query that ran, with its window and filters, for the whole team">
                          <Plus className="h-4 w-4 mr-2" />
                          Save Search
                        </Button>
                      </DialogTrigger>
                      <DialogContent>
                        <DialogHeader>
                          <DialogTitle>Save Search</DialogTitle>
                        </DialogHeader>
                        <div className="space-y-3">
                          <p className="text-xs text-muted-foreground">Saves exactly this query for the whole team (Saved Searches page, scheduler and alerting):</p>
                          <code className="block text-xs font-mono bg-muted rounded p-2 break-all" data-testid="text-save-search-query">{searchResults.query}</code>
                          <Input id="save-name" placeholder="Enter a name for this search" />
                          <Button
                            onClick={() => {
                              const input = document.getElementById('save-name') as HTMLInputElement;
                              if (input?.value) saveSearch(input.value);
                            }}
                          >
                            Save
                          </Button>
                        </div>
                      </DialogContent>
                    </Dialog>
                    {/* A notebook belongs to one tenant: not offered for a sweep or the all-tenants view. */}
                    {!searchResults.sweep && getSelectedTenant() !== "all" && searchResults.query?.trim() && (
                      <AddToNotebookDialog query={searchResults.query} />
                    )}
                    <Button variant="outline" size="sm" onClick={() => {
                      // The raw line is exported alongside the parsed message —
                      // an export that carried only the parser's summary was
                      // useless as evidence to hand to anyone downstream.
                      //
                      // ONE ordered column spec drives both the header and every
                      // row. Previously a literal 8-field header sat beside a
                      // 9-value row mapper: the parser/agent value in third
                      // position had no label, so `Level` labelled the parser,
                      // `Category` labelled the level, and every column after
                      // that was shifted by one. A spreadsheet reading that file
                      // shows severity under the wrong heading and the raw
                      // payload under `Message` — evidence that misleads
                      // whoever it is handed to (v80 CODE-REVIEW-003).
                      //
                      // Tabs and newlines in a value would also split a row, so
                      // every cell is escaped to keep the file rectangular.
                      const cell = (v: unknown) =>
                        String(v ?? "").replace(/\\/g, "\\\\").replace(/\t/g, "\\t").replace(/\r?\n/g, "\\n");
                      const COLUMNS: Array<{ header: string; value: (log: any) => unknown }> = [
                        { header: "Timestamp",          value: (l) => l.timestamp },
                        { header: "Source",             value: (l) => l.source },
                        { header: "Parser / Agent Type", value: (l) => l.rawPayload?.parserUsed ?? l.sourceAgentType ?? "" },
                        { header: "Level",              value: (l) => l.level },
                        { header: "Category",           value: (l) => l.category },
                        { header: "Source IP",          value: (l) => l.sourceIp ?? "" },
                        { header: "User",               value: (l) => l.user ?? "" },
                        { header: "Message",            value: (l) => l.message },
                        // An archived row whose documents were not loaded says so: an empty Raw
                        // cell reads as "nothing was retained", which is not what is known.
                        { header: "Raw",                value: (l) => l.payloadFetched === false ? "(archived — retained documents not loaded)" : (l.rawPayload?.raw ?? "") },
                      ];
                      // Groups and projected rows export their own columns — the event
                      // columns would be nine blanks and no count.
                      const exportColumns = shape.kind === "events" ? COLUMNS : shape.columns.map((c) => ({ header: columnLabel(c), value: (l: any) => cellText(l?.[c]) }));
                      const rows = (searchResults?.logs ?? []).map(log =>
                        exportColumns.map(c => cell(c.value(log))).join("\t")
                      );
                      // The server hands this page the first 200 rows of the
                      // match; Total Logs may be tens of thousands. A partial
                      // file says so — in its name, in a leading comment line
                      // and in the toast — rather than reading as the whole
                      // result once it is handed to someone else.
                      const total = searchResults?.totalCount ?? rows.length;
                      const partial = total > rows.length;
                      const note = partial
                        ? `# Partial export: the ${formatNumber(rows.length)} rows on screen of ${formatNumber(total)} matched. Narrow the search, or export every row from ExQL Explorer.`
                        : null;
                      const tsv = [...(note ? [note] : []), exportColumns.map(c => c.header).join("\t"), ...rows].join("\n");
                      const blob = new Blob([tsv], { type: "text/tab-separated-values" });
                      const a = document.createElement("a");
                      a.href = URL.createObjectURL(blob);
                      a.download = partial ? `exsiem-logs-partial-${rows.length}-of-${total}-${Date.now()}.tsv` : `exsiem-logs-${Date.now()}.tsv`;
                      a.click();
                      URL.revokeObjectURL(a.href);
                      toast({
                        title: partial ? "Export is partial" : "Export complete",
                        description: partial
                          ? `Exported the ${formatNumber(rows.length)} rows on screen of ${formatNumber(total)} matched — narrow the search, or export every row from ExQL Explorer.`
                          : `Exported ${formatNumber(rows.length)} row${rows.length === 1 ? "" : "s"}.`,
                        ...(partial ? { variant: "destructive" as const } : {}),
                      });
                    }}>
                      <Download className="h-4 w-4 mr-2" />
                      Export Results
                    </Button>
                    </div>
                  </div>
                </CardHeader>
                <CardContent>
                  {(searchResults.logs ?? []).length === 0 ? (
                    <div className="text-center py-12 text-muted-foreground">
                      <Search className="h-10 w-10 mx-auto mb-3 opacity-40" />
                      <p className="font-medium">No log entries matched this search</p>
                      <p className="text-xs mt-1">Try widening the time range, removing filters, or rephrasing in natural language.</p>
                    </div>
                  ) : shape.kind !== "events" ? (
                    <ResultTable columns={shape.columns} rows={searchResults.logs ?? []} />
                  ) : entriesView === "table" ? (
                    <LogEventsTable
                      logs={searchResults.logs ?? []}
                      onSelectLog={openLogDetail}
                      showRaw={showRaw}
                      showTenant={!!searchResults.sweep || (isSuperAdmin && tenantScope === "all")}
                      tenantNames={tenantNameById}
                      levelClass={getLogLevelColor}
                    />
                  ) : (
                    <LogResultsList
                      logs={searchResults.logs ?? []}
                      onSelectLog={openLogDetail}
                      onEvidenceLoaded={applyEvidence}
                      onViewOffense={loadOffenseDetails}
                      onCreateOffense={createOffenseFromLog}
                      showRaw={showRaw}
                      onPivot={refineSearch}
                      showTenant={!!searchResults.sweep || (isSuperAdmin && tenantScope === "all")}
                      tenantNames={tenantNameById}
                    />
                  )}
                </CardContent>
              </Card>
            </div>
          )}

          {/* Empty State */}
          {!searchResults && !searchMutation.isPending && (
            <Card className="text-center py-12">
              <CardContent>
                <Search className="mx-auto h-12 w-12 text-muted-foreground mb-4" />
                <h3 className="text-lg font-medium text-foreground mb-2">
                  Search your logs
                </h3>
                <p className="text-muted-foreground mb-6">
                  {aiAvailable
                    ? "Enter an exact ExQL query, or switch to Ask AI above to describe what you're looking for in plain English."
                    : "Enter an exact ExQL query — field:value shortcuts, quoted phrases, and pipes are all supported."}
                </p>
                <div className="max-w-2xl mx-auto">
                  <Input
                    placeholder={aiAvailable ? "Try: 'Show me failed login attempts from the last hour'" : "Try: message:\"failed login\" level:error"}
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") {
                        handleSearch();
                      }
                    }}
                  />
                </div>
              </CardContent>
            </Card>
          )}

          {/* Log Detail Modal */}
          <Dialog open={isLogDetailOpen} onOpenChange={setIsLogDetailOpen}>
            <DialogContent className="max-w-4xl">
              <DialogHeader>
                <DialogTitle className="flex items-center gap-2">
                  <FileText className="h-5 w-5" />
                  Log Entry Details
                </DialogTitle>
                {/* The way BACK to the case. A search opened from a case's
                    Observables panel attaches here in one click; any other
                    search offers my open cases. Evidence, not a clipboard. */}
                {selectedLog && (
                  <div className="flex items-center gap-2 pt-1">
                    <AttachToCase
                      log={selectedLog}
                      // CC-04/M-101-04 (Hotfix Bug Assessment, 2026-10-01): record the
                      // query that ACTUALLY produced this row (searchResults.query —
                      // the executed ExQL, Ask AI included) rather than the live search
                      // box, which can already hold unexecuted edits by the time a row
                      // is attached as evidence.
                      query={searchResults?.query ?? searchQuery}
                      fromCaseId={fromCaseId}
                      fromCaseTitle={fromCase.data?.title}
                    />
                  </div>
                )}
              </DialogHeader>
              {selectedLog && (
                <div className="space-y-6">
                  {/* Basic Info */}
                  <div className="grid grid-cols-2 gap-4">
                    <div>
                      <label className="text-sm font-medium">Timestamp</label>
                      <p className="text-sm text-muted-foreground">{formatTimestamp(selectedLog.timestamp)}</p>
                    </div>
                    <div>
                      <label className="text-sm font-medium">Source</label>
                      <p className="text-sm text-muted-foreground">{selectedLog.source}</p>
                    </div>
                    <div>
                      <label className="text-sm font-medium">Level</label>
                      {/* V75-EXQL-003, one layer down: the row card stopped
                          defaulting a projected-away level to INFO, and this
                          dialog kept doing it — the gate pinned the `log.`
                          spelling and never saw `selectedLog.`. An absent level
                          is unknown, and saying INFO is a claim about evidence
                          that was never selected. */}
                      {selectedLog.level ? (
                        <Badge variant="outline" className={getLogLevelColor(selectedLog.level)}>
                          {String(selectedLog.level).toUpperCase()}
                        </Badge>
                      ) : (
                        <Badge variant="outline" className="text-muted-foreground border-muted-foreground/40" title="Not selected by this query's projection">
                          — not selected
                        </Badge>
                      )}
                    </div>
                    <div>
                      <label className="text-sm font-medium">Category</label>
                      {selectedLog.category ? (
                        <Badge variant="secondary">{selectedLog.category}</Badge>
                      ) : (
                        <Badge variant="outline" className="text-muted-foreground border-muted-foreground/40">— not selected</Badge>
                      )}
                    </div>
                  </div>

                  {/* Message */}
                  <div>
                    <label className="text-sm font-medium">Message</label>
                    <div className="bg-muted p-3 rounded-lg mt-1">
                      <p className="text-sm font-mono">{selectedLog.message}</p>
                    </div>
                  </div>

                  {/* The parsed field bag. This dialog is where an analyst came
                      looking for "everything about this event" and got six
                      fields, while the ECS document behind the row carried the
                      process, the file hash, the DNS question and the MITRE
                      technique. Filterable, and every value re-runs the search
                      narrowed to it. */}
                  <div>
                    <label className="text-sm font-medium mb-1 block">Parsed fields</label>
                    <LogFieldTable log={selectedLog} onPivot={refineSearch} columns={2} />
                  </div>

                  {/* Raw log — the verbatim line the device sent. `message` above
                      is the parser's summary of this and is frequently much
                      shorter (a SonicWall scan alert parses to "Possible port
                      scan detected" while the raw line still carries src/dst,
                      ports, interface and firewall serial). Analysts need the
                      original to confirm a finding, so it is shown whenever the
                      row still carries one. */}
                  {selectedLog.payloadFetched === false && (
                    <div data-testid="detail-archived-evidence">
                      <label className="text-sm font-medium">Raw Log</label>
                      <ArchivedEvidence id={selectedLog.id} timestamp={selectedLog.timestamp} tenantId={selectedLog.tenantId} onLoaded={applyEvidence} />
                    </div>
                  )}
                  {selectedLog.rawPayload?.raw && (
                    <div>
                      <div className="flex items-center justify-between mb-1">
                        <label className="text-sm font-medium">Raw Log</label>
                        <div className="flex items-center gap-2">
                          {selectedLog.rawPayload.parserUsed && (
                            <Badge variant="outline" className="text-xs">
                              parser: {String(selectedLog.rawPayload.parserUsed)}
                            </Badge>
                          )}
                          {/* From the event to a rule for it: the raw line is handed to the
                              rule editor, which reads it and offers each value as a condition. */}
                          <Button
                            variant="outline"
                            size="sm"
                            className="h-6 px-2 text-xs"
                            onClick={() => {
                              try { sessionStorage.setItem("exsiem.ruleSample", String(selectedLog.rawPayload?.raw ?? "").slice(0, 8000)); } catch { /* storage unavailable: the editor opens with an empty sample box */ }
                              setLocation("/correlation-rules?sample=1");
                            }}
                            data-testid="button-create-rule-from-event"
                          >
                            Create a rule from this event
                          </Button>
                          <Button
                            variant="ghost"
                            size="sm"
                            className="h-6 px-2 text-xs"
                            onClick={() => {
                              void copyText(String(selectedLog.rawPayload?.raw ?? "")).then((copied) => toast(copied
                                ? { title: "Raw log copied" }
                                : { title: "Copy failed", description: "Clipboard unavailable on this origin — select the text and copy it manually.", variant: "destructive" }));
                            }}
                            data-testid="button-copy-raw-log"
                          >
                            Copy
                          </Button>
                        </div>
                      </div>
                      <div className="bg-sidebar text-sidebar-foreground p-3 rounded-lg max-h-64 overflow-auto">
                        <pre
                          className="text-xs font-mono whitespace-pre-wrap break-all"
                          data-testid="text-raw-log"
                        >
                          {selectedLog.rawPayload.raw}
                        </pre>
                      </div>
                    </div>
                  )}

                  {/* Network Info */}
                  {(selectedLog.sourceIp || selectedLog.destinationIp || selectedLog.port) && (
                    <div>
                      <label className="text-sm font-medium mb-2 block">Network Information</label>
                      <div className="grid grid-cols-3 gap-4">
                        {selectedLog.sourceIp && (
                          <div>
                            <span className="text-xs text-muted-foreground">Source IP</span>
                            <p className="text-sm font-mono">{selectedLog.sourceIp}</p>
                          </div>
                        )}
                        {selectedLog.destinationIp && (
                          <div>
                            <span className="text-xs text-muted-foreground">Destination IP</span>
                            <p className="text-sm font-mono">{selectedLog.destinationIp}</p>
                          </div>
                        )}
                        {selectedLog.port && (
                          <div>
                            <span className="text-xs text-muted-foreground">Port</span>
                            <p className="text-sm font-mono">{selectedLog.port}</p>
                          </div>
                        )}
                      </div>
                    </div>
                  )}

                  {/* Threat Analysis */}
                  <div className="border-t pt-4">
                    <div className="grid grid-cols-2 gap-4">
                      {selectedLog.threatScore && (
                        <div>
                          <label className="text-sm font-medium">Threat Score</label>
                          <div className="flex items-center gap-2">
                            <Badge 
                              variant="outline"
                              className={selectedLog.threatScore > 70 ? "text-red-600" : 
                                       selectedLog.threatScore > 40 ? "text-yellow-600" : "text-green-600"}
                            >
                              {selectedLog.threatScore}%
                            </Badge>
                          </div>
                        </div>
                      )}
                      {selectedLog.offenseId && (
                        <div>
                          <label className="text-sm font-medium">Associated Offense</label>
                          <div className="flex items-center gap-2">
                            <Badge variant="destructive">{selectedLog.offenseTitle}</Badge>
                            <Button
                              variant="outline"
                              size="sm"
                              onClick={() => loadOffenseDetails(selectedLog.offenseId!)}
                            >
                              <ExternalLink className="h-3 w-3 mr-1" />
                              View Details
                            </Button>
                          </div>
                        </div>
                      )}
                    </div>
                  </div>

                  {/* IOCs */}
                  {selectedLog.iocs && selectedLog.iocs.length > 0 && (
                    <div>
                      <label className="text-sm font-medium mb-2 block">Indicators of Compromise</label>
                      <div className="flex flex-wrap gap-2">
                        {selectedLog.iocs.map((ioc: string) => (
                          <Badge key={ioc} variant="destructive" className="text-xs">
                            {ioc}
                          </Badge>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Actions */}
                  <div className="border-t pt-4">
                    <div className="flex items-center gap-2">
                      {!selectedLog.offenseId && (
                        <Button
                          onClick={() => createOffenseFromLog(selectedLog)}
                          disabled={createOffenseMutation.isPending}
                        >
                          <Plus className="h-4 w-4 mr-2" />
                          Create Offense
                        </Button>
                      )}
                      {/* Link this row to an EXISTING offense (#129): a picker over
                          the tenant's active offenses, posting to
                          POST /api/offenses/:id/logs. "Browse Offenses" used to open
                          the queue and say linking was not available. */}
                      <LinkToOffense log={selectedLog} onLinked={applyOffenseLink} />
                      <Button variant="ghost" size="sm" onClick={() => setLocation("/offenses")} title="Open the offense queue">
                        <ExternalLink className="h-4 w-4 mr-2" />
                        Browse Offenses
                      </Button>
                    </div>
                  </div>
                </div>
              )}
            </DialogContent>
          </Dialog>

          {/* Offense Detail Modal */}
          <Dialog open={isOffenseDetailOpen} onOpenChange={setIsOffenseDetailOpen}>
            <DialogContent className="max-w-4xl">
              <DialogHeader>
                <DialogTitle className="flex items-center gap-2">
                  <AlertTriangle className="h-5 w-5" />
                  Offense Details
                </DialogTitle>
              </DialogHeader>
              {selectedOffense && (
                <div className="space-y-6">
                  <div className="grid grid-cols-2 gap-4">
                    <div>
                      <label className="text-sm font-medium">Title</label>
                      <p className="text-lg font-semibold">{selectedOffense.title}</p>
                    </div>
                    <div>
                      <label className="text-sm font-medium">Status</label>
                      <Badge 
                        variant={selectedOffense.status === "open" ? "destructive" : 
                                selectedOffense.status === "resolved" ? "default" : "secondary"}
                      >
                        {(selectedOffense.status || 'unknown').toUpperCase()}
                      </Badge>
                    </div>
                    <div>
                      <label className="text-sm font-medium">Severity</label>
                      <Badge
                        variant="outline"
                        className={getThreatLevelColor(selectedOffense.severity)}
                      >
                        {(selectedOffense.severity || 'unknown').toUpperCase()}
                      </Badge>
                    </div>
                    <div>
                      <label className="text-sm font-medium">Risk Score</label>
                      <p className="text-2xl font-bold">{selectedOffense.riskScore}</p>
                    </div>
                  </div>

                  <div>
                    <label className="text-sm font-medium">Description</label>
                    <p className="text-sm text-muted-foreground mt-1">{selectedOffense.description}</p>
                  </div>

                  <div className="grid grid-cols-3 gap-4">
                    <Card>
                      <CardContent className="p-4 text-center">
                        <p className="text-2xl font-bold">{selectedOffense.logCount}</p>
                        <p className="text-sm text-muted-foreground">Associated Logs</p>
                      </CardContent>
                    </Card>
                    <Card>
                      <CardContent className="p-4 text-center">
                        <p className="text-2xl font-bold">{selectedOffense.artifactCount}</p>
                        <p className="text-sm text-muted-foreground">Digital Artifacts</p>
                      </CardContent>
                    </Card>
                    <Card>
                      <CardContent className="p-4 text-center">
                        <p className="text-2xl font-bold">
                          {Math.floor((new Date().getTime() - new Date(selectedOffense.createdAt).getTime()) / (1000 * 60 * 60 * 24))}
                        </p>
                        <p className="text-sm text-muted-foreground">Days Open</p>
                      </CardContent>
                    </Card>
                  </div>

                  <div className="flex items-center gap-2">
                    <Button onClick={() => setLocation(`/offenses/${selectedOffense.id}`)}>
                      <ExternalLink className="h-4 w-4 mr-2" />
                      View Full Offense
                    </Button>
                    <Button variant="outline" onClick={() => setLocation(`/offenses/${selectedOffense.id}`)}>
                      <FileText className="h-4 w-4 mr-2" />
                      View Timeline
                    </Button>
                  </div>
                </div>
              )}
            </DialogContent>
          </Dialog>
        </PageContainer>
      </div>
    </RoleGuard>
  );
}