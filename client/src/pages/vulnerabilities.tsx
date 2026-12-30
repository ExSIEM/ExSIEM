import { Fragment, useEffect, useState } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useQuery } from "@tanstack/react-query";
import { apiDownload } from "@/lib/queryClient";
import { useToast } from "@/hooks/use-toast";
import { formatDistanceToNow } from "date-fns";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Badge } from "@/components/ui/badge";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  ArrowLeft,
  Bug,
  ChevronDown,
  ChevronRight,
  ExternalLink,
  Search,
  ShieldCheck,
  X,
} from "lucide-react";
import { formatDateTime, formatNumber } from "@/lib/clock";

interface VulnFinding {
  id: string;
  tenantId: string;
  hostname: string;
  assetId: string;
  agentId: string;
  source: string;
  vulnId: string;
  cveIds: string[];
  packageName: string;
  packageVersion: string;
  packageEcosystem: string | null;
  severity: "critical" | "high" | "medium" | "low" | "unknown";
  cvssScore: number | null;
  summary: string;
  fixedIn: string | null;
  status: "active" | "resolved";
  firstSeen: string;
  lastSeen: string;
}

interface VulnSummary {
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  hostsAffected: number;
}

interface VulnResponse {
  findings: VulnFinding[];
  summary: VulnSummary;
  total?: number;
  limit?: number;
  offset?: number;
}

const SEVERITY_BADGE_CLASSES: Record<string, string> = {
  critical: "bg-red-100 text-red-800 dark:bg-red-900 dark:text-red-200",
  high: "bg-orange-100 text-orange-800 dark:bg-orange-900 dark:text-orange-200",
  medium: "bg-yellow-100 text-yellow-800 dark:bg-yellow-900 dark:text-yellow-200",
  low: "bg-blue-100 text-blue-800 dark:bg-blue-900 dark:text-blue-200",
  unknown: "bg-muted text-muted-foreground",
};

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "unknown"];

// Namespace facet: maps a friendly filter value to the finding `source` sent
// to the API. "all" clears the filter.
const SOURCE_FACETS: Array<{ value: string; label: string; source?: string }> = [
  { value: "all", label: "All Sources" },
  { value: "os-package", label: "OS Packages", source: "osv" },
  { value: "app-dependency", label: "App Dependencies", source: "osv-dep" },
  { value: "windows-update", label: "Missing Windows Updates", source: "windows-update" },
  { value: "installed-software", label: "Installed Software (NVD)", source: "nvd" },
];

function severityBadgeClass(severity: string): string {
  return SEVERITY_BADGE_CLASSES[severity] || SEVERITY_BADGE_CLASSES.unknown;
}

// A short, human label for the ecosystem/source of a finding, shown as a badge.
function ecosystemLabel(finding: { packageEcosystem: string | null; source: string }): string {
  if (finding.source === "windows-update") return "Windows Update";
  if (finding.packageEcosystem) return finding.packageEcosystem;
  if (finding.source === "osv-dep") return "app dependency";
  return "OS package";
}

function getInitialParam(name: string): string {
  try {
    return new URLSearchParams(window.location.search).get(name) || "";
  } catch {
    return "";
  }
}

function relativeTime(value: string | null | undefined): string {
  if (!value) return "—";
  const d = new Date(value);
  if (isNaN(d.getTime())) return "—";
  return formatDistanceToNow(d, { addSuffix: true });
}

export default function VulnerabilitiesPage({ embedded = false }: { embedded?: boolean }) {
  const { toast } = useToast();
  // Deep-link support: /vulnerabilities?hostname=X (and optionally
  // ?severity= / ?status=) — e.g. from the Assets page "View CVEs" action.
  const [severity, setSeverity] = useState<string>(() => {
    const s = getInitialParam("severity");
    return SEVERITY_ORDER.includes(s) ? s : "all";
  });
  const [status, setStatus] = useState<string>(() =>
    getInitialParam("status") === "resolved" ? "resolved" : "active"
  );
  const [hostnameInput, setHostnameInput] = useState<string>(() => getInitialParam("hostname"));
  const [hostname, setHostname] = useState<string>(hostnameInput);
  const [sourceFacet, setSourceFacet] = useState<string>(() => {
    const s = getInitialParam("source");
    const match = SOURCE_FACETS.find((f) => f.source === s);
    return match ? match.value : "all";
  });
  // ?q= — the exact CVE/alias or package name a click carries in from the
  // Vulnerability Overview's "Most widespread CVEs" and "Most exposed
  // packages" tables (vulnerability-overview.tsx). It used to be a dead
  // param: this page had no q handling at all, so the click silently
  // dropped the analyst on the unfiltered list with no error and no sign
  // anything happened.
  const [q, setQ] = useState<string>(() => getInitialParam("q"));
  const [expandedId, setExpandedId] = useState<string | null>(null);

  // Debounce the hostname text filter so we don't refetch on every keystroke.
  useEffect(() => {
    const t = setTimeout(() => setHostname(hostnameInput.trim()), 400);
    return () => clearTimeout(t);
  }, [hostnameInput]);

  // Server-side pagination: a large estate can hold far more findings than one
  // page. The summary cards stay accurate because the server aggregates them in
  // SQL over the whole filtered set, not just the returned page.
  const VULN_PAGE_SIZE = 50;
  const [vulnPage, setVulnPage] = useState(0);
  useEffect(() => { setVulnPage(0); }, [severity, status, hostname, sourceFacet, q]);

  const params = new URLSearchParams();
  if (severity !== "all") params.set("severity", severity);
  params.set("status", status);
  if (hostname) params.set("hostname", hostname);
  const sourceValue = SOURCE_FACETS.find((f) => f.value === sourceFacet)?.source;
  if (sourceValue) params.set("source", sourceValue);
  if (q) params.set("q", q);
  params.set("limit", String(VULN_PAGE_SIZE));
  params.set("offset", String(vulnPage * VULN_PAGE_SIZE));
  const vulnUrl = `/api/vulnerabilities?${params.toString()}`;

  const { data, isLoading, isError } = useQuery<VulnResponse>({
    queryKey: [vulnUrl],
    refetchInterval: 30_000,
    placeholderData: (prev) => prev, // keep the page visible while the next loads
  });

  const findings = data?.findings ?? [];
  const summary = data?.summary;
  const totalFindings = data?.total ?? summary?.total ?? 0;
  const totalVulnPages = Math.max(1, Math.ceil(totalFindings / VULN_PAGE_SIZE));
  const hasFilters = severity !== "all" || !!hostname || status !== "active" || sourceFacet !== "all" || !!q;

  const summaryCards: Array<{ label: string; value: number | undefined; className: string }> = [
    { label: "Total Active", value: summary?.total, className: "" },
    { label: "Critical", value: summary?.critical, className: "text-red-600 dark:text-red-400" },
    { label: "High", value: summary?.high, className: "text-orange-600 dark:text-orange-400" },
    { label: "Medium", value: summary?.medium, className: "text-yellow-600 dark:text-yellow-400" },
    { label: "Low", value: summary?.low, className: "text-blue-600 dark:text-blue-400" },
    { label: "Hosts Affected", value: summary?.hostsAffected, className: "" },
  ];

  if (isError) {
    return (
      <div className="flex min-h-[60vh] items-center justify-center">
        <p className="text-red-500 text-lg">Failed to load vulnerabilities. Please refresh the page.</p>
      </div>
    );
  }

  return (
    <RoleGuard minimum="analyst" fallback="page">
      <div className="p-6">
        <div className="space-y-6">
          <div className="flex items-center justify-between">
            <div className="flex items-center space-x-4">
              {!embedded && (<Button variant="ghost" size="sm" onClick={() => window.history.back()}>
                <ArrowLeft className="h-4 w-4 mr-2" />
                Back
              </Button>)}
              <div>
                {!embedded && (<h1 className="text-3xl font-bold flex items-center gap-2">
                  <Bug className="h-7 w-7" />
                  Vulnerabilities
                </h1>)}
                <p className="text-muted-foreground">
                  CVE findings from OS packages and application dependencies (npm, PyPI, Maven, and more), plus missing Windows security updates
                </p>
              </div>
            </div>
          </div>

          {/* Summary cards */}
          <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-4">
            {summaryCards.map((card) => (
              <Card key={card.label}>
                <CardHeader className="pb-2">
                  <CardTitle className="text-sm font-medium text-muted-foreground">
                    {card.label}
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  {isLoading ? (
                    <div className="h-8 w-12 rounded bg-muted animate-pulse" />
                  ) : (
                    <p className={`text-2xl font-bold ${card.className}`}>{card.value ?? 0}</p>
                  )}
                </CardContent>
              </Card>
            ))}
          </div>

          {/* Filters */}
          <div className="flex flex-wrap items-center gap-3">
            <Select value={severity} onValueChange={setSeverity}>
              <SelectTrigger className="w-[160px]">
                <SelectValue placeholder="Severity" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All Severities</SelectItem>
                <SelectItem value="critical">Critical</SelectItem>
                <SelectItem value="high">High</SelectItem>
                <SelectItem value="medium">Medium</SelectItem>
                <SelectItem value="low">Low</SelectItem>
                <SelectItem value="unknown">Unknown</SelectItem>
              </SelectContent>
            </Select>

            <Select value={status} onValueChange={setStatus}>
              <SelectTrigger className="w-[140px]">
                <SelectValue placeholder="Status" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="active">Active</SelectItem>
                <SelectItem value="resolved">Resolved</SelectItem>
              </SelectContent>
            </Select>

            <Select value={sourceFacet} onValueChange={setSourceFacet}>
              <SelectTrigger className="w-[210px]">
                <SelectValue placeholder="Source" />
              </SelectTrigger>
              <SelectContent>
                {SOURCE_FACETS.map((f) => (
                  <SelectItem key={f.value} value={f.value}>{f.label}</SelectItem>
                ))}
              </SelectContent>
            </Select>

            {/* The vulnerability report — the findings as a document, scoped by the
                filters above (status is not a report filter: a report always
                covers what is active plus what was resolved in its window). */}
            <div className="flex items-center gap-1 ml-auto" data-testid="vuln-report-actions">
              <span className="text-xs text-muted-foreground mr-1">Report</span>
              {(["pdf", "csv", "json"] as const).map((fmt) => (
                <Button
                  key={fmt}
                  variant="outline"
                  size="sm"
                  data-testid={`button-vuln-report-${fmt}`}
                  onClick={() => {
                    const params = new URLSearchParams({ format: fmt, periodDays: "30" });
                    if (severity && severity !== "all") params.set("severity", severity);
                    if (hostname) params.set("hostname", hostname);
                    const src = SOURCE_FACETS.find((f) => f.value === sourceFacet)?.source;
                    if (src) params.set("source", src);
                    if (q) params.set("q", q); // the CVE/package filter the list honours; the report used to drop it
                    // Through the transport helper, not a navigation: a navigation
                    // carries no selected-tenant header, so a superadmin working in
                    // another workspace would get their own tenant's report.
                    void apiDownload(`/api/vulnerabilities/report?${params.toString()}`, `vulnerability-report.${fmt}`)
                      .catch((e: unknown) => toast({ title: "Report failed", description: e instanceof Error ? e.message : String(e), variant: "destructive" }));
                  }}
                >
                  {fmt.toUpperCase()}
                </Button>
              ))}
            </div>

            <div className="relative">
              <Search className="h-4 w-4 absolute left-3 top-1/2 -translate-y-1/2 text-muted-foreground" />
              <Input
                className="pl-9 w-[240px]"
                placeholder="Filter by hostname..."
                value={hostnameInput}
                onChange={(e) => setHostnameInput(e.target.value)}
              />
            </div>

            {/* Deep-linked from Vulnerability Overview: shown as a dismissible
                chip so the analyst sees WHY the list is narrowed, rather than
                a query string with no on-page trace. */}
            {q && (
              <Badge variant="secondary" className="gap-1.5 pl-2.5 pr-1.5 py-1" data-testid="badge-vuln-q-filter">
                {q}
                <button
                  type="button"
                  aria-label={`Clear filter: ${q}`}
                  className="rounded-sm hover:bg-muted-foreground/20"
                  onClick={() => setQ("")}
                >
                  <X className="h-3 w-3" />
                </button>
              </Badge>
            )}

            {hasFilters && (
              <Button
                variant="ghost"
                size="sm"
                onClick={() => {
                  setSeverity("all");
                  setStatus("active");
                  setHostnameInput("");
                  setHostname("");
                  setSourceFacet("all");
                  setQ("");
                }}
              >
                Clear filters
              </Button>
            )}
          </div>

          {/* Findings */}
          {isLoading ? (
            <div className="grid gap-4">
              {[...Array(3)].map((_, i) => (
                <Card key={i} className="animate-pulse">
                  <CardHeader className="h-20 bg-muted"></CardHeader>
                </Card>
              ))}
            </div>
          ) : findings.length === 0 ? (
            <Card>
              <CardContent className="flex flex-col items-center justify-center py-16">
                <ShieldCheck className="h-12 w-12 text-muted-foreground mb-4" />
                <h3 className="text-lg font-semibold mb-2">
                  {hasFilters ? "No Findings Match Your Filters" : "No Vulnerability Findings"}
                </h3>
                <p className="text-muted-foreground text-center max-w-xl">
                  {hasFilters
                    ? "Try broadening the severity, status, source, or hostname filters."
                    : "Findings appear automatically after an agent with software inventory (or dependency scanning) enabled reports in. OS packages are matched against OSV for Linux distros (Debian, Ubuntu, RHEL, Alpine); application dependencies are matched for npm, PyPI, Maven, Go, RubyGems, Packagist, crates.io, and NuGet on any OS. Windows hosts additionally surface missing security updates (patch inventory, not CVE matching)."}
                </p>
              </CardContent>
            </Card>
          ) : (
            <Card>
              <CardContent className="p-0 overflow-x-auto">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead className="w-8"></TableHead>
                      <TableHead>Severity</TableHead>
                      <TableHead>Vulnerability</TableHead>
                      <TableHead>CVEs</TableHead>
                      <TableHead>Package</TableHead>
                      <TableHead>Ecosystem</TableHead>
                      <TableHead>Fixed In</TableHead>
                      <TableHead>Host</TableHead>
                      <TableHead className="text-right">CVSS</TableHead>
                      <TableHead>Last Seen</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {findings.map((finding) => {
                      const expanded = expandedId === finding.id;
                      return (
                        <Fragment key={finding.id}>
                          <TableRow
                            className="cursor-pointer"
                            onClick={() => setExpandedId(expanded ? null : finding.id)}
                          >
                            <TableCell className="pr-0">
                              {expanded ? (
                                <ChevronDown className="h-4 w-4 text-muted-foreground" />
                              ) : (
                                <ChevronRight className="h-4 w-4 text-muted-foreground" />
                              )}
                            </TableCell>
                            <TableCell>
                              <Badge
                                variant="outline"
                                className={severityBadgeClass(finding.severity)}
                              >
                                {finding.severity}
                              </Badge>
                            </TableCell>
                            <TableCell>
                              <a
                                href={`https://osv.dev/vulnerability/${encodeURIComponent(finding.vulnId)}`}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="inline-flex items-center gap-1 font-mono text-sm text-blue-600 dark:text-blue-400 hover:underline"
                                onClick={(e) => e.stopPropagation()}
                              >
                                {finding.vulnId}
                                <ExternalLink className="h-3 w-3" />
                              </a>
                            </TableCell>
                            <TableCell>
                              {finding.cveIds && finding.cveIds.length > 0 ? (
                                <span className="text-sm">
                                  {finding.cveIds.map((cve, i) => (
                                    <span key={cve}>
                                      {i > 0 && ", "}
                                      <a
                                        href={`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve)}`}
                                        target="_blank"
                                        rel="noopener noreferrer"
                                        className="font-mono text-blue-600 dark:text-blue-400 hover:underline"
                                        onClick={(e) => e.stopPropagation()}
                                      >
                                        {cve}
                                      </a>
                                    </span>
                                  ))}
                                </span>
                              ) : (
                                <span className="text-muted-foreground">—</span>
                              )}
                            </TableCell>
                            <TableCell className="font-mono text-sm">
                              {finding.source === "windows-update"
                                ? finding.packageName
                                : `${finding.packageName}@${finding.packageVersion}`}
                            </TableCell>
                            <TableCell>
                              <Badge variant="secondary" className="font-mono text-xs">
                                {ecosystemLabel(finding)}
                              </Badge>
                            </TableCell>
                            <TableCell>
                              {finding.fixedIn ? (
                                <span className="font-mono text-sm">{finding.fixedIn}</span>
                              ) : (
                                <span className="text-muted-foreground italic text-sm">no fix yet</span>
                              )}
                            </TableCell>
                            <TableCell className="text-sm">{finding.hostname}</TableCell>
                            <TableCell className="text-right text-sm">
                              {typeof finding.cvssScore === "number"
                                ? finding.cvssScore.toFixed(1)
                                : "—"}
                            </TableCell>
                            <TableCell
                              className="text-sm text-muted-foreground whitespace-nowrap"
                              title={finding.lastSeen ? formatDateTime(finding.lastSeen) : undefined}
                            >
                              {relativeTime(finding.lastSeen)}
                            </TableCell>
                          </TableRow>
                          {expanded && (
                            <TableRow className="bg-muted/40 hover:bg-muted/40">
                              <TableCell></TableCell>
                              <TableCell colSpan={9}>
                                <div className="py-2 space-y-2 text-sm">
                                  <p className="whitespace-pre-wrap">
                                    {finding.summary || "No description available for this finding."}
                                  </p>
                                  <p className="text-xs text-muted-foreground">
                                    Source: {finding.source || "unknown"} · First seen:{" "}
                                    {relativeTime(finding.firstSeen)} · Status: {finding.status}
                                  </p>
                                </div>
                              </TableCell>
                            </TableRow>
                          )}
                        </Fragment>
                      );
                    })}
                  </TableBody>
                </Table>

                {/* Server-side pagination — the summary cards above stay accurate
                    because the server aggregates them over the whole filtered set. */}
                {totalFindings > 0 && (
                  <div className="flex items-center justify-between border-t border-gray-200 dark:border-gray-700 pt-4 mt-4">
                    <p className="text-sm text-muted-foreground">
                      Showing {vulnPage * VULN_PAGE_SIZE + 1}–{Math.min((vulnPage + 1) * VULN_PAGE_SIZE, totalFindings)} of {formatNumber(totalFindings)}
                    </p>
                    <div className="flex items-center gap-2">
                      <Button
                        variant="outline"
                        size="sm"
                        disabled={vulnPage === 0 || isLoading}
                        onClick={() => setVulnPage((p) => Math.max(0, p - 1))}
                      >
                        Previous
                      </Button>
                      <span className="text-sm text-muted-foreground">
                        Page {vulnPage + 1} of {formatNumber(totalVulnPages)}
                      </span>
                      <Button
                        variant="outline"
                        size="sm"
                        disabled={vulnPage + 1 >= totalVulnPages || isLoading}
                        onClick={() => setVulnPage((p) => p + 1)}
                      >
                        Next
                      </Button>
                    </div>
                  </div>
                )}
              </CardContent>
            </Card>
          )}
        </div>
      </div>
    </RoleGuard>
  );
}
