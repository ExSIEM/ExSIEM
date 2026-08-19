import { useQuery } from "@tanstack/react-query";
import { Badge } from "@/components/ui/badge";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Shield, MapPin, AlertTriangle } from "lucide-react";
import { tenantHeaders } from "@/lib/queryClient";

const CLASS_COLORS: Record<string, string> = {
  malicious: "bg-red-600 text-white border-red-700",
  suspicious: "bg-yellow-600 text-white border-yellow-700",
  clean: "bg-green-700 text-white border-green-800",
  unknown: "bg-gray-600 text-white border-gray-700",
};

interface IpReputationSource {
  name: string;
  score: number;
  categories: string[];
  confidence: number;
}

interface GeoData {
  country?: string;
  countryCode?: string;
  region?: string;
  city?: string;
  isp?: string;
  org?: string;
}

interface IocMatch {
  id: string;
  type: string;
  severity: string;
  description: string;
  tags: string[];
}

interface InternalActivity {
  alertCount: number;
  offenseCount: number;
  totalEvents: number;
}

interface IpReputationData {
  ip: string;
  overallScore: number;
  classification: "clean" | "suspicious" | "malicious" | "unknown";
  sources: IpReputationSource[];
  geolocation: GeoData | null;
  iocMatches: IocMatch[];
  internalActivity: InternalActivity;
  lastUpdated: string;
}

export function IpReputationBadge({ ip }: { ip: string }) {
  const { data, isLoading } = useQuery<IpReputationData>({
    queryKey: ["/api/reputation/ip", ip],
    // Stays a raw fetch because a miss is tolerated (`null`, badge hides) rather
    // than thrown — but it must still carry the selected-tenant scope, or the
    // badge reports the DEFAULT tenant's view of an IP next to another tenant's row.
    queryFn: () => fetch(`/api/reputation/ip/${encodeURIComponent(ip)}`, { credentials: "include", headers: tenantHeaders() }).then(r => r.ok ? r.json() : null),
    staleTime: 5 * 60 * 1000,
    enabled: !!ip,
  });

  if (!ip) return null;
  if (isLoading) return <Badge variant="outline" className="text-xs">...</Badge>;

  const classification = data?.classification ?? "unknown";
  const score = data?.overallScore ?? 0;
  const geo = data?.geolocation;

  const iconColor =
    classification === "malicious" ? "text-red-300" :
    classification === "suspicious" ? "text-yellow-300" :
    "text-green-300";

  return (
    <Popover>
      <PopoverTrigger asChild>
        <Badge
          className={`cursor-pointer text-xs ${CLASS_COLORS[classification] ?? CLASS_COLORS["unknown"]}`}
        >
          <Shield className="h-3 w-3 mr-1" />
          {ip} {score > 0 && `(${score})`}
        </Badge>
      </PopoverTrigger>
      <PopoverContent className="w-80 p-3">
        <div className="space-y-2">
          <div className="font-semibold flex items-center gap-2">
            <AlertTriangle className={`h-4 w-4 ${iconColor}`} />
            {ip} &mdash; {classification.toUpperCase()}
          </div>
          <div className="text-sm text-muted-foreground">
            Risk Score: <span className="font-bold text-foreground">{score}/100</span>
          </div>
          {geo && (
            <div className="text-sm flex items-center gap-1">
              <MapPin className="h-3 w-3 text-muted-foreground" />
              {[geo.city, geo.region, geo.country].filter(Boolean).join(", ")}
              {geo.isp && (
                <span className="text-muted-foreground ml-1">({geo.isp})</span>
              )}
            </div>
          )}
          {data?.iocMatches && data.iocMatches.length > 0 && (
            <div className="text-sm text-red-400">
              &#9888; {data.iocMatches.length} IOC match
              {data.iocMatches.length > 1 ? "es" : ""} in database
            </div>
          )}
          {data?.internalActivity && data.internalActivity.alertCount > 0 && (
            <div className="text-sm text-yellow-400">
              {data.internalActivity.alertCount} alert
              {data.internalActivity.alertCount > 1 ? "s" : ""} in last 30 days
            </div>
          )}
          {data?.sources && data.sources.length > 0 && (
            <div className="text-xs text-muted-foreground">
              Sources: {data.sources.map((s) => s.name).join(", ")}
            </div>
          )}
        </div>
      </PopoverContent>
    </Popover>
  );
}
