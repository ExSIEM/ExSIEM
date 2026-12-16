/**
 * IP geolocation — link a MaxMind (GeoLite2) license, load the database, and
 * see how old it is and whether it is being kept current.
 *
 * The API for this existed with no screen: the only way to link a license was
 * a hand-written request, so most installs had no local GeoIP database at all,
 * and one that did was never refreshed (server/geoipAutoSync.ts does that now).
 *
 * The database is one per deployment, so changing it is superadmin work; an
 * admin sees the status. The license key is write-only: it is never read back.
 */
import { useState } from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import { formatNumber } from "@/lib/clock";
import { useRole } from "@/hooks/useRole";
import { formatDateTime, formatNumber } from "@/lib/clock";

interface GeoipConfig {
  accountId: string | null;
  editionId: string;
  enabled: boolean;
  hasLicense: boolean;
  syncStatus: { state: "never" | "syncing" | "success" | "error"; lastSyncAt: string | null; networkCount: number; error: string | null; lastCheckedAt?: string | null; lastCheckNote?: string | null };
  autoSync: { everyDays: number; active: boolean; reason: string; freshness: { level: "ok" | "warning" | "not_verified"; title: string; message: string } };
}

const EDITIONS = [
  { id: "GeoLite2-City", label: "City (country, city, coordinates)" },
  { id: "GeoLite2-Country", label: "Country only (smaller, faster to load)" },
];
const KEY = ["/api/geoip/maxmind"];

export function GeoipCard() {
  const { isSuperAdmin } = useRole();
  const { toast } = useToast();
  const qc = useQueryClient();
  const { data, isLoading, isError } = useQuery<GeoipConfig>({ queryKey: KEY, queryFn: () => apiJson<GeoipConfig>("/api/geoip/maxmind"), refetchInterval: (q) => (q.state.data?.syncStatus.state === "syncing" ? 4000 : false) });
  const [accountId, setAccountId] = useState<string | null>(null);
  const [licenseKey, setLicenseKey] = useState("");
  const [editionId, setEditionId] = useState<string | null>(null);

  const done = () => qc.invalidateQueries({ queryKey: KEY });
  const fail = (title: string) => (e: any) => toast({ title, description: e?.message ?? String(e), variant: "destructive" });

  const save = useMutation({
    mutationFn: (enabled: boolean) => apiJson<GeoipConfig>("/api/geoip/maxmind", "PUT", {
      accountId: accountId ?? data?.accountId ?? "", editionId: editionId ?? data?.editionId, enabled,
      ...(licenseKey.trim() ? { licenseKey: licenseKey.trim() } : {}),
    }),
    onSuccess: () => { setLicenseKey(""); toast({ title: "Saved" }); void done(); },
    onError: fail("Could not save"),
  });
  const test = useMutation({
    mutationFn: () => apiJson<{ ok: boolean; message: string }>("/api/geoip/maxmind/test", "POST"),
    onSuccess: (r) => toast({ title: r.ok ? "License works" : "License did not work", description: r.message, variant: r.ok ? undefined : "destructive" }),
    onError: fail("Could not test the license"),
  });
  const sync = useMutation({
    mutationFn: () => apiJson<GeoipConfig["syncStatus"]>("/api/geoip/maxmind/sync", "POST", {}),
    onSuccess: (s) => { toast({ title: "Database loaded", description: `${formatNumber(s.networkCount)} networks` }); void done(); },
    onError: (e: any) => { fail("Sync did not complete")(e); void done(); },
  });

  if (isLoading) return null;
  if (isError || !data) {
    return (
      <Card data-testid="card-geoip">
        <CardHeader><CardTitle className="text-lg">IP geolocation</CardTitle></CardHeader>
        <CardContent><p className="text-sm text-muted-foreground" data-testid="geoip-unavailable">The GeoIP status could not be read.</p></CardContent>
      </Card>
    );
  }

  const f = data.autoSync.freshness;
  const s = data.syncStatus;
  const busy = save.isPending || test.isPending || sync.isPending || s.state === "syncing";
  return (
    <Card data-testid="card-geoip">
      <CardHeader>
        <CardTitle className="text-lg">IP geolocation</CardTitle>
        <CardDescription>
          The country and city shown for an address come from a MaxMind GeoLite2 database held on this server — lookups never leave it.
          GeoLite2 is free; the license key comes from a MaxMind account.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="rounded-md border p-3 space-y-1" data-testid="geoip-status">
          <div className="flex flex-wrap items-center gap-2">
            <Badge variant={f.level === "warning" ? "destructive" : f.level === "ok" ? "default" : "secondary"} data-testid="geoip-level">
              {f.level === "warning" ? "Needs attention" : f.level === "ok" ? "Current" : "Not set up"}
            </Badge>
            <span className="font-medium min-w-0" data-testid="geoip-headline">{s.state === "syncing" ? "Loading the database…" : f.title}</span>
          </div>
          <p className="text-sm text-muted-foreground" data-testid="geoip-message">{f.message}</p>
          <dl className="text-sm grid grid-cols-1 sm:grid-cols-3 gap-x-4 gap-y-1 pt-1">
            <div><dt className="text-muted-foreground">Last loaded</dt><dd data-testid="geoip-last-sync">{s.lastSyncAt ? formatDateTime(s.lastSyncAt) : "never"}</dd></div>
            <div><dt className="text-muted-foreground">Last checked for a newer one</dt><dd data-testid="geoip-last-check">{s.lastCheckedAt ? formatDateTime(s.lastCheckedAt) : "not yet"}</dd></div>
            <div><dt className="text-muted-foreground">Automatic refresh</dt><dd data-testid="geoip-auto">{data.autoSync.active ? `every ${data.autoSync.everyDays} days` : `off — ${data.autoSync.reason}`}</dd></div>
          </dl>
        </div>

        {isSuperAdmin ? (
          <div className="space-y-3" data-testid="geoip-setup">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1">
                <Label htmlFor="geoip-account">MaxMind account ID</Label>
                <Input id="geoip-account" data-testid="input-geoip-account" inputMode="numeric" value={accountId ?? data.accountId ?? ""} onChange={(e) => setAccountId(e.target.value)} placeholder="e.g. 123456" />
              </div>
              <div className="space-y-1">
                <Label htmlFor="geoip-license">License key</Label>
                <Input id="geoip-license" data-testid="input-geoip-license" type="password" autoComplete="off" value={licenseKey} onChange={(e) => setLicenseKey(e.target.value)}
                  placeholder={data.hasLicense ? "A key is saved — type a new one to replace it" : "Paste the license key"} />
              </div>
            </div>
            <div className="space-y-1">
              <Label>Database</Label>
              <div className="flex flex-wrap gap-2" role="radiogroup" aria-label="GeoLite2 edition">
                {EDITIONS.map((e) => {
                  const on = (editionId ?? data.editionId) === e.id;
                  return (
                    <Button key={e.id} type="button" size="sm" role="radio" aria-checked={on} variant={on ? "default" : "outline"} onClick={() => setEditionId(e.id)} data-testid={`geoip-edition-${e.id}`}>
                      {e.label}
                    </Button>
                  );
                })}
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-3">
              <div className="flex items-center gap-2">
                <Switch id="geoip-enabled" checked={data.enabled} disabled={busy} onCheckedChange={(v) => save.mutate(v)} data-testid="switch-geoip-enabled" />
                <Label htmlFor="geoip-enabled">Use this database for lookups and keep it current</Label>
              </div>
            </div>
            <div className="flex flex-wrap gap-2">
              <Button size="sm" disabled={busy} onClick={() => save.mutate(data.enabled)} data-testid="button-geoip-save">Save</Button>
              <Button size="sm" variant="outline" disabled={busy || !data.hasLicense} onClick={() => test.mutate()} data-testid="button-geoip-test">Test the license</Button>
              <Button size="sm" variant="outline" disabled={busy || !data.hasLicense} onClick={() => sync.mutate()} data-testid="button-geoip-sync">
                {sync.isPending || s.state === "syncing" ? "Loading…" : "Sync now"}
              </Button>
            </div>
            <p className="text-xs text-muted-foreground">
              The first sync is started here, so a mistyped key is seen straight away. After that ExSIEM asks MaxMind for a newer database on its own and downloads only when there is one.
              A server with no internet access loads the archive from a file instead (see the configuration reference, <code>GEOIP_IMPORT_DIR</code>).
            </p>
          </div>
        ) : (
          <p className="text-sm text-muted-foreground" data-testid="geoip-superadmin-only">The database is shared by every tenant on this server, so linking a license and syncing it is done by a superadmin.</p>
        )}
      </CardContent>
    </Card>
  );
}
