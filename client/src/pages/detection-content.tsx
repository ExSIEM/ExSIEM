import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Switch } from "@/components/ui/switch";
import { useToast } from "@/hooks/use-toast";
import { apiRequest } from "@/lib/queryClient";
import { BookOpen, RefreshCw, AlertTriangle, Info } from "lucide-react";

interface CatalogEntry {
  catalogId: string;
  name: string;
  description: string;
  url: string;
  format: string;
  licence: string;
  configured: boolean;
  isEnabled: boolean;
  sourceId: string | null;
  lastPolledAt: string | null;
  lastStatus: string | null;
  lastError: string | null;
  rulesImported: number;
}

function relative(iso: string | null): string {
  if (!iso) return "never";
  const ms = Date.now() - new Date(iso).getTime();
  if (!Number.isFinite(ms) || ms < 0) return "just now";
  const mins = Math.floor(ms / 60000);
  if (mins < 1) return "just now";
  if (mins < 60) return `${mins}m ago`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.floor(hours / 24)}d ago`;
}

/** `embedded` — rendered as a tab of a combined screen (components/layout/TabbedScreen.tsx): no page header of its own. */
export default function DetectionContentPage({ embedded = false }: { embedded?: boolean } = {}) {
  void embedded; // this screen draws no page header, so there is nothing to leave out
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const { data: catalog, isLoading, isError: catalogError } = useQuery<CatalogEntry[]>({
    queryKey: ["/api/detection-content/catalog"],
  });

  const toggle = useMutation({
    mutationFn: ({ catalogId, isEnabled }: { catalogId: string; isEnabled: boolean }) =>
      apiRequest(`/api/detection-content/catalog/${catalogId}`, "PUT", { isEnabled }).then((r) => r.json()),
    onSuccess: (data: any) => {
      // The server's message states the safety property (rules import disabled)
      // at the moment the operator acts, rather than burying it in docs.
      toast({ title: data.isEnabled ? "Source enabled" : "Source disabled", description: data.message });
      queryClient.invalidateQueries({ queryKey: ["/api/detection-content/catalog"] });
    },
    onError: (err: any) =>
      toast({ title: "Could not update source", description: err?.message ?? "Unknown error", variant: "destructive" }),
  });

  const syncNow = useMutation({
    mutationFn: (sourceId: string) =>
      apiRequest(`/api/detection-content/sources/${sourceId}/poll`, "POST").then((r) => r.json()),
    onSuccess: (data: any) => {
      toast({
        title: data.imported > 0 ? `Imported ${data.imported} rule(s)` : "Nothing new to import",
        description: data.message,
      });
      queryClient.invalidateQueries({ queryKey: ["/api/detection-content/catalog"] });
    },
    onError: (err: any) =>
      toast({ title: "Sync failed", description: err?.message ?? "Unknown error", variant: "destructive" }),
  });

  return (
    <div className="p-6 space-y-6 max-w-5xl">
      <div className="space-y-1">
        <h1 className="text-2xl font-bold flex items-center gap-2">
          <BookOpen className="h-6 w-6" />
          Detection Content
        </h1>
        <p className="text-muted-foreground text-sm">
          Subscribe to community detection sources. Enabled sources are polled on a
          schedule and their Sigma rules imported into your detection library.
        </p>
      </div>

      {/* The one thing an operator must understand before flipping a switch. */}
      <Card className="border-amber-500/40">
        <CardHeader className="pb-3">
          <CardTitle className="text-base flex items-center gap-2">
            <Info className="h-4 w-4 text-amber-500" />
            Imported rules arrive disabled
          </CardTitle>
          <CardDescription>
            A detection rule is executable content — it creates alerts, which drive
            offenses, notifications and SOAR playbooks. Rules pulled from a remote
            source therefore import <strong>switched off</strong>, and you enable the
            ones you want on the Detection Rules page. Every imported rule records
            where it came from and under what licence.
          </CardDescription>
        </CardHeader>
      </Card>

      {isLoading ? (
        <p className="text-muted-foreground text-sm">Loading sources…</p>
      ) : catalogError ? (
        <p className="text-red-500 text-sm">Couldn't load the detection-content catalog. Please retry.</p>
      ) : (
        <div className="space-y-3">
          {(catalog ?? []).map((entry) => (
            <Card key={entry.catalogId} data-testid={`source-${entry.catalogId}`}>
              <CardHeader className="pb-3">
                <div className="flex items-start justify-between gap-4">
                  <div className="space-y-1 min-w-0">
                    <CardTitle className="text-base flex items-center gap-2 flex-wrap">
                      {entry.name}
                      <Badge variant="outline" className="font-normal">{entry.licence}</Badge>
                      {entry.lastStatus === "error" && (
                        <Badge variant="destructive" className="font-normal flex items-center gap-1">
                          <AlertTriangle className="h-3 w-3" /> last sync failed
                        </Badge>
                      )}
                    </CardTitle>
                    <CardDescription>{entry.description}</CardDescription>
                  </div>
                  <Switch
                    checked={entry.isEnabled}
                    disabled={toggle.isPending}
                    onCheckedChange={(isEnabled) => toggle.mutate({ catalogId: entry.catalogId, isEnabled })}
                    aria-label={`${entry.isEnabled ? "Disable" : "Enable"} ${entry.name}`}
                    data-testid={`toggle-${entry.catalogId}`}
                  />
                </div>
              </CardHeader>
              {entry.configured && (
                <CardContent className="pt-0 flex items-center justify-between gap-4 flex-wrap">
                  <div className="text-xs text-muted-foreground space-x-3">
                    <span>Last sync: {relative(entry.lastPolledAt)}</span>
                    <span>Rules imported: {entry.rulesImported}</span>
                    {entry.lastError && (
                      <span className="text-destructive">Error: {entry.lastError}</span>
                    )}
                  </div>
                  {entry.sourceId && (
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={syncNow.isPending}
                      onClick={() => syncNow.mutate(entry.sourceId!)}
                      data-testid={`sync-${entry.catalogId}`}
                    >
                      <RefreshCw className="h-3.5 w-3.5 mr-1.5" />
                      {syncNow.isPending ? "Syncing…" : "Sync now"}
                    </Button>
                  )}
                </CardContent>
              )}
            </Card>
          ))}
        </div>
      )}
    </div>
  );
}
