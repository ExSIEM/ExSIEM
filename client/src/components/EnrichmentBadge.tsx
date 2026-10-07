import { useQuery } from "@tanstack/react-query";
import { Badge } from "@/components/ui/badge";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Loader2, Skull, AlertTriangle, ShieldCheck, Shield, Globe, Server } from "lucide-react";
import { tenantHeaders } from "@/lib/queryClient";
import { formatDateTime } from "@/lib/clock";

export interface EnrichmentResult {
  indicator: string;
  type: string | null;
  malicious: boolean;
  confidence: number;
  sources: string[];
  tags: string[];
  country?: string;
  asn?: string;
  lastSeen?: string;
  cachedAt: string | null;
  pending?: boolean;
}

interface EnrichmentBadgeProps {
  ip: string;
}

function TagPill({ tag }: { tag: string }) {
  const colorMap: Record<string, string> = {
    botnet: "bg-red-900/60 text-red-300 border-red-800",
    scanner: "bg-orange-900/60 text-orange-300 border-orange-800",
    "tor-exit": "bg-purple-900/60 text-purple-300 border-purple-800",
    ransomware: "bg-red-900/60 text-red-300 border-red-800",
    phishing: "bg-yellow-900/60 text-yellow-300 border-yellow-800",
    spam: "bg-yellow-900/60 text-yellow-300 border-yellow-800",
    "suspicious-range": "bg-orange-900/60 text-orange-300 border-orange-800",
    "scan-activity": "bg-orange-900/60 text-orange-300 border-orange-800",
    "high-abuse": "bg-red-900/60 text-red-300 border-red-800",
    "reported-abuse": "bg-yellow-900/60 text-yellow-300 border-yellow-800",
    "private-ip": "bg-gray-700 text-gray-400 border-gray-600",
  };

  const cls = colorMap[tag] ?? "bg-gray-800 text-gray-400 border-gray-700";

  return (
    <span className={`inline-block rounded px-1.5 py-0.5 text-[10px] font-medium border ${cls}`}>
      {tag}
    </span>
  );
}

export function EnrichmentBadge({ ip }: EnrichmentBadgeProps) {
  const { data, isLoading } = useQuery<EnrichmentResult>({
    queryKey: ["/api/ioc/enrich", ip],
    queryFn: () =>
      // Raw on purpose: a failed enrichment is tolerated (`null`) rather than
      // thrown. It still needs the tenant scope — an enrichment verdict shown
      // beside a row must be the verdict for the tenant the row belongs to.
      fetch(`/api/ioc/enrich/${encodeURIComponent(ip)}`, { credentials: "include", headers: tenantHeaders() }).then(r =>
        r.ok ? r.json() : null
      ),
    staleTime: 3_600_000, // 1 hour
    enabled: !!ip,
    refetchInterval: (query) => {
      // Poll every 5s while enrichment is in progress, but give up after ~2
      // minutes: this badge renders once per table row, so N never-resolving
      // enrichments (feed down, provider misconfigured) otherwise poll at
      // N × 12 req/min indefinitely.
      const d = query.state.data as EnrichmentResult | undefined;
      return d?.pending && query.state.dataUpdateCount < 24 ? 5_000 : false;
    },
  });

  if (!ip) return null;

  // Loading state
  if (isLoading) {
    return (
      <Badge variant="outline" className="text-xs gap-1 text-gray-400 border-gray-600">
        <Loader2 className="h-3 w-3 animate-spin" />
        Checking...
      </Badge>
    );
  }

  // Pending state (enrichment triggered, waiting for result)
  if (!data || data.pending || data.cachedAt === null) {
    return (
      <Badge variant="outline" className="text-xs gap-1 text-gray-400 border-gray-600">
        <Loader2 className="h-3 w-3 animate-spin" />
        Enriching...
      </Badge>
    );
  }

  // No external enrichment configured and no heuristic hit
  if (data.sources.length === 0 && data.confidence === 0 && !data.malicious) {
    return (
      <Badge variant="outline" className="text-xs text-gray-500 dark:text-gray-400 border-gray-700">
        <Shield className="h-3 w-3 mr-1" />
        No intel
      </Badge>
    );
  }

  // Determine badge appearance
  const isMalicious = data.malicious || data.confidence >= 50;
  const isSuspicious = !isMalicious && data.confidence >= 20;

  const badgeClass = isMalicious
    ? "bg-red-700 text-white border-red-600 hover:bg-red-600"
    : isSuspicious
    ? "bg-yellow-700 text-white border-yellow-600 hover:bg-yellow-600"
    : "bg-green-800 text-white border-green-700 hover:bg-green-700";

  const Icon = isMalicious ? Skull : isSuspicious ? AlertTriangle : ShieldCheck;

  const label = isMalicious
    ? `Malicious (${data.confidence}%)`
    : isSuspicious
    ? `Suspicious (${data.confidence}%)`
    : "Clean";

  return (
    <Popover>
      <PopoverTrigger asChild>
        <Badge className={`cursor-pointer text-xs gap-1 ${badgeClass}`}>
          <Icon className="h-3 w-3" />
          {label}
        </Badge>
      </PopoverTrigger>
      <PopoverContent className="w-80 p-3 space-y-3 bg-gray-900 border-gray-700 text-sm">
        {/* Header */}
        <div className="flex items-center gap-2">
          <Icon className={`h-4 w-4 flex-shrink-0 ${isMalicious ? "text-red-400" : isSuspicious ? "text-yellow-400" : "text-green-400"}`} />
          <span className="font-semibold text-gray-100 font-mono truncate">{ip}</span>
          <span className={`ml-auto text-xs font-bold ${isMalicious ? "text-red-400" : isSuspicious ? "text-yellow-400" : "text-green-400"}`}>
            {label}
          </span>
        </div>

        {/* Confidence bar */}
        <div className="space-y-1">
          <div className="flex justify-between text-xs text-gray-400">
            <span>Threat confidence</span>
            <span>{data.confidence}%</span>
          </div>
          <div className="h-1.5 w-full rounded bg-gray-700">
            <div
              className={`h-full rounded ${isMalicious ? "bg-red-500" : isSuspicious ? "bg-yellow-500" : "bg-green-500"}`}
              style={{ width: `${data.confidence}%` }}
            />
          </div>
        </div>

        {/* Geo / ASN */}
        {(data.country || data.asn) && (
          <div className="flex items-center gap-3 text-xs text-gray-400">
            {data.country && (
              <span className="flex items-center gap-1">
                <Globe className="h-3 w-3" />
                {data.country}
              </span>
            )}
            {data.asn && (
              <span className="flex items-center gap-1">
                <Server className="h-3 w-3" />
                {data.asn}
              </span>
            )}
          </div>
        )}

        {/* Tags */}
        {data.tags.length > 0 && (
          <div className="flex flex-wrap gap-1">
            {data.tags.map(tag => (
              <TagPill key={tag} tag={tag} />
            ))}
          </div>
        )}

        {/* Sources */}
        {data.sources.length > 0 ? (
          <div className="text-xs text-gray-500 dark:text-gray-400">
            Sources: {data.sources.join(", ")}
          </div>
        ) : (
          <div className="text-xs text-gray-600 italic">No external enrichment configured</div>
        )}

        {/* Cache timestamp */}
        {data.cachedAt && (
          <div className="text-[10px] text-gray-600">
            Enriched: {formatDateTime(data.cachedAt)}
          </div>
        )}
      </PopoverContent>
    </Popover>
  );
}
