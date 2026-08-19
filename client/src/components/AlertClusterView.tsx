import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { motion, AnimatePresence } from "framer-motion";
import { Card, CardContent } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { ChevronDown, ChevronUp, Clock, Layers, Loader2, AlertTriangle } from "lucide-react";
import { apiRequest } from "@/lib/queryClient";

// ── Types ────────────────────────────────────────────────────────────────────

export interface AlertCluster {
  clusterId: string;
  tenantId: string;
  category: string;
  normalizedMessage: string;
  severity: string;
  count: number;
  sourceIps: string[];
  firstSeen: string;
  lastSeen: string;
  representativeAlertId: string;
  sampleMessages: string[];
}

// ── Helpers ──────────────────────────────────────────────────────────────────

const SEVERITY_COLORS: Record<string, string> = {
  critical: "bg-red-500 text-white",
  high: "bg-orange-500 text-white",
  medium: "bg-yellow-500 text-black",
  low: "bg-blue-500 text-white",
  informational: "bg-gray-500 text-white",
};

const SEVERITY_BORDER: Record<string, string> = {
  critical: "border-red-500/40",
  high: "border-orange-500/40",
  medium: "border-yellow-500/40",
  low: "border-blue-500/40",
  informational: "border-gray-500/40",
};

/** Replace `<PLACEHOLDER>` tokens with styled pill spans */
function renderNormalizedMessage(msg: string): React.ReactNode[] {
  const parts = msg.split(/(<[A-Z_]+>)/g);
  return parts.map((part, i) => {
    if (/^<[A-Z_]+>$/.test(part)) {
      return (
        <span
          key={i}
          className="inline-block rounded bg-gray-700 px-1 py-0 text-xs font-mono text-gray-300 mx-0.5"
        >
          {part.replace(/[<>]/g, "")}
        </span>
      );
    }
    return <span key={i}>{part}</span>;
  });
}

/** Human-readable relative time: "2m ago", "1h ago" */
function relativeTime(dateStr: string): string {
  const diff = Date.now() - new Date(dateStr).getTime();
  if (isNaN(diff)) return "—";
  const mins = Math.floor(diff / 60_000);
  if (mins < 1) return "just now";
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  return `${Math.floor(hrs / 24)}d ago`;
}

// ── Single Cluster Row ───────────────────────────────────────────────────────

function ClusterRow({ cluster }: { cluster: AlertCluster }) {
  const [expanded, setExpanded] = useState(false);

  const borderClass = SEVERITY_BORDER[cluster.severity] ?? "border-gray-500/40";

  return (
    <motion.div
      layout
      initial={{ opacity: 0, y: 6 }}
      animate={{ opacity: 1, y: 0 }}
      exit={{ opacity: 0, y: -6 }}
      transition={{ duration: 0.18 }}
    >
      <Card className={`border ${borderClass} bg-gray-900/60 mb-2`}>
        <CardContent className="p-4">
          {/* ── Main row ── */}
          <div className="flex items-start gap-3">
            {/* Severity badge */}
            <Badge className={`${SEVERITY_COLORS[cluster.severity] ?? "bg-gray-500 text-white"} shrink-0 uppercase text-[10px] tracking-wide`}>
              {cluster.severity}
            </Badge>

            {/* Message */}
            <div className="flex-1 min-w-0">
              <p className="text-sm text-gray-100 leading-snug truncate">
                {renderNormalizedMessage(cluster.normalizedMessage)}
              </p>

              {/* Meta row */}
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1 mt-1.5 text-xs text-gray-400">
                {/* Timespan */}
                <span className="flex items-center gap-1">
                  <Clock className="h-3 w-3" />
                  {relativeTime(cluster.lastSeen)}
                  {cluster.firstSeen !== cluster.lastSeen && (
                    <span className="text-gray-500 dark:text-gray-400"> – {relativeTime(cluster.firstSeen)}</span>
                  )}
                </span>

                {/* Category */}
                <span className="capitalize text-gray-500 dark:text-gray-400">{cluster.category.replace(/_/g, " ")}</span>

                {/* Source IPs */}
                {cluster.sourceIps.length > 0 && (
                  <span className="flex items-center gap-1">
                    <span className="text-gray-500 dark:text-gray-400">{cluster.sourceIps.length} source IP{cluster.sourceIps.length !== 1 ? "s" : ""}:</span>
                    {cluster.sourceIps.map((ip) => (
                      <span
                        key={ip}
                        className="rounded bg-gray-800 px-1.5 py-0 font-mono text-[10px] text-cyan-300"
                      >
                        {ip}
                      </span>
                    ))}
                  </span>
                )}
              </div>
            </div>

            {/* Count badge + expand */}
            <div className="flex items-center gap-2 shrink-0">
              <motion.div
                key={cluster.count}
                initial={{ scale: 1.3 }}
                animate={{ scale: 1 }}
                transition={{ type: "spring", stiffness: 400, damping: 20 }}
                className="flex items-center justify-center w-10 h-10 rounded-full bg-gray-800 border border-gray-700 text-sm font-bold text-white"
              >
                {cluster.count > 999 ? "999+" : cluster.count}
              </motion.div>

              <Button
                size="sm"
                variant="ghost"
                className="h-8 w-8 p-0"
                onClick={() => setExpanded((v) => !v)}
                aria-label={expanded ? "Collapse cluster" : "Expand cluster"}
              >
                {expanded ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
              </Button>
            </div>
          </div>

          {/* ── Expanded sample messages ── */}
          <AnimatePresence>
            {expanded && (
              <motion.div
                key="samples"
                initial={{ height: 0, opacity: 0 }}
                animate={{ height: "auto", opacity: 1 }}
                exit={{ height: 0, opacity: 0 }}
                transition={{ duration: 0.2 }}
                className="overflow-hidden"
              >
                <div className="mt-3 pl-3 border-l-2 border-gray-700 space-y-1.5">
                  <p className="text-xs font-semibold text-gray-400 uppercase tracking-wide mb-1">
                    Sample messages ({cluster.sampleMessages.length})
                  </p>
                  {cluster.sampleMessages.map((msg, i) => (
                    <p key={i} className="text-xs text-gray-300 font-mono bg-gray-800/50 rounded px-2 py-1 break-all">
                      {msg}
                    </p>
                  ))}
                  {cluster.count > cluster.sampleMessages.length && (
                    <p className="text-xs text-gray-500 dark:text-gray-400">
                      …and {cluster.count - cluster.sampleMessages.length} more similar event{cluster.count - cluster.sampleMessages.length !== 1 ? "s" : ""}
                    </p>
                  )}
                </div>
              </motion.div>
            )}
          </AnimatePresence>
        </CardContent>
      </Card>
    </motion.div>
  );
}

// ── Main Component ───────────────────────────────────────────────────────────

interface AlertClusterViewProps {
  severityFilter?: string;
  hours?: number;
  limit?: number;
}

export function AlertClusterView({ severityFilter, hours = 1, limit = 50 }: AlertClusterViewProps) {
  const params = new URLSearchParams({ limit: String(limit), hours: String(hours) });
  if (severityFilter && severityFilter !== "all") params.set("severity", severityFilter);

  const { data: clusters = [], isLoading, isError } = useQuery<AlertCluster[]>({
    queryKey: ["/api/siem/alerts/clustered", severityFilter, hours, limit],
    queryFn: () =>
      apiRequest(`/api/siem/alerts/clustered?${params}`, "GET").then((r: Response) => {
        if (!r.ok) throw new Error(`Failed to fetch clustered alerts: ${r.status}`);
        return r.json();
      }),
    refetchInterval: 30_000,
  });

  if (isLoading) {
    return (
      <div className="flex items-center justify-center py-16">
        <Loader2 className="h-8 w-8 animate-spin text-gray-400" />
      </div>
    );
  }

  if (isError) {
    return (
      <div className="flex items-center justify-center py-16 text-red-400 gap-2">
        <AlertTriangle className="h-5 w-5" />
        <span className="text-sm">Failed to load clustered alerts.</span>
      </div>
    );
  }

  if (clusters.length === 0) {
    return (
      <div className="flex flex-col items-center justify-center py-16 text-gray-500 dark:text-gray-400 gap-2">
        <Layers className="h-10 w-10" />
        <p className="text-sm">No alert clusters found in the last {hours === 1 ? "hour" : `${hours} hours`}.</p>
      </div>
    );
  }

  const totalEvents = clusters.reduce((s, c) => s + c.count, 0);

  return (
    <div>
      {/* Summary bar */}
      <div className="mb-3 text-xs text-gray-400 flex items-center gap-2">
        <Layers className="h-3.5 w-3.5" />
        <span>
          <span className="font-semibold text-white">{clusters.length}</span> clusters ·{" "}
          <span className="font-semibold text-white">{totalEvents}</span> total events · last {hours === 1 ? "hour" : `${hours}h`}
        </span>
      </div>

      {/* Cluster rows */}
      <motion.div layout>
        <AnimatePresence initial={false}>
          {clusters.map((cluster) => (
            <ClusterRow key={cluster.clusterId} cluster={cluster} />
          ))}
        </AnimatePresence>
      </motion.div>
    </div>
  );
}
