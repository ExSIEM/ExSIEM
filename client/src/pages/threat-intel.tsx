import { useState } from "react";
import { RoleGuard, ContentDevOnly } from "@/components/RoleGuard";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { NumberInput } from "@/components/ui/number-input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogDescription } from "@/components/ui/dialog";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import SIEMNavigation from "@/components/SIEMNavigation";
import {
  Shield, Globe, RefreshCw, Plus, Trash2, AlertTriangle, CheckCircle,
  XCircle, Clock, Database, Loader2, Rss, Zap, Activity
} from "lucide-react";
import { formatNumber, formatTime } from "@/lib/clock";

interface ThreatFeed {
  id: string;
  name: string;
  type: string;
  url: string;
  isEnabled: boolean;
  pollIntervalMinutes: number;
  lastPollAt?: string;
  iocCount: number;
  status: string;
  lastError?: string;
}

/** `embedded` — rendered as a tab of a combined screen (components/layout/TabbedScreen.tsx): no page header of its own. */
export default function ThreatIntelHub({ embedded = false }: { embedded?: boolean } = {}) {
  const [showAddFeed, setShowAddFeed] = useState(false);
  const [newFeed, setNewFeed] = useState({ name: "", type: "taxii", url: "", apiKey: "", isEnabled: true, pollIntervalMinutes: 60 });
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const { data: feeds = [], isLoading, isError: feedsError } = useQuery<ThreatFeed[]>({
    queryKey: ["/api/threat-intel/feeds"],
  });

  // Only the total is shown here — fetch the count, not the whole IOC list.
  const { data: iocCountData } = useQuery<{ total: number }>({
    queryKey: ["/api/iocs/count"],
  });
  const iocTotal = iocCountData?.total ?? 0;

  const pollMutation = useMutation({
    mutationFn: () => apiJson("/api/threat-intel/poll", "POST"),
    onSuccess: (data: any) => {
      queryClient.invalidateQueries({ queryKey: ["/api/threat-intel/feeds"] });
      queryClient.invalidateQueries({ queryKey: ["/api/iocs/count"] });
      // A distinct query key ("/api/threat-intel/feeds/stats") — feeding the
      // Active Feeds / Total IOCs headline cards — is not covered by the
      // /feeds invalidation above (TanStack Query matches by key-array
      // equality, not URL prefix), so it needs its own invalidation or the
      // cards sit on their pre-poll totals next to this very toast.
      void queryClient.invalidateQueries({ queryKey: ["/api/threat-intel/feeds/stats"] });
      // The cycle says when it did not run (busy) and what it left alone
      // (skipped); "Poll Complete — 0 feeds polled" used to cover both.
      if (data?.busy) {
        toast({ title: "A poll is already running", description: "The scheduler's cycle is still in progress. Try again in a moment.", variant: "destructive" });
        return;
      }
      toast({
        title: data?.feeds ? "Threat Intel Poll Complete" : "Nothing polled",
        description: `${data?.feeds || 0} feeds polled${data?.skipped ? `, ${data.skipped} skipped (within their interval)` : ""}, ${data?.totalIngested || 0} IOCs processed, ${data?.totalMatched || 0} log matches`,
        ...(data?.feeds ? {} : { variant: "destructive" as const }),
      });
    },
    onError: (err: any) => toast({ title: "Poll Failed", description: err?.message || 'Operation failed', variant: "destructive" }),
  });

  const addFeedMutation = useMutation({
    mutationFn: (feed: any) => apiJson("/api/threat-intel/feeds", "POST", feed),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/threat-intel/feeds"] });
      void queryClient.invalidateQueries({ queryKey: ["/api/threat-intel/feeds/stats"] });
      toast({ title: "Feed added" });
      setShowAddFeed(false);
      setNewFeed({ name: "", type: "taxii", url: "", apiKey: "", isEnabled: true, pollIntervalMinutes: 60 });
    },
    onError: (err: any) => toast({ title: "Failed", description: err?.message || 'Operation failed', variant: "destructive" }),
  });

  const deleteFeedMutation = useMutation({
    mutationFn: (id: string) => apiJson(`/api/threat-intel/feeds/${id}`, "DELETE"),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/threat-intel/feeds"] });
      void queryClient.invalidateQueries({ queryKey: ["/api/threat-intel/feeds/stats"] });
      toast({ title: "Feed removed" });
    },
    onError: (err: any) => toast({ title: "Error", description: err.message || "Failed to remove feed", variant: "destructive" }),
  });

  // errorFeeds stays local — it drives a visible list. The two headline cards
  // are counted server-side: the feed list caps at 500 (createdAt DESC), so
  // "Total IOCs" folded over it summed only the 500 most recently added feeds.
  const { data: feedStats } = useQuery<{ total: number; active: number; error: number; totalIocs: number }>({
    queryKey: ["/api/threat-intel/feeds/stats"],
  });
  const errorFeeds = feeds.filter(f => f.status === "error");

  const typeColors: Record<string, string> = {
    taxii: "bg-blue-100 text-blue-800 dark:bg-blue-900 dark:text-blue-200",
    misp: "bg-purple-100 text-purple-800 dark:bg-purple-900 dark:text-purple-200",
    abusech: "bg-red-100 text-red-800 dark:bg-red-900 dark:text-red-200",
    otx: "bg-amber-100 text-amber-800 dark:bg-amber-900 dark:text-amber-200",
    csv: "bg-muted text-foreground",
    json: "bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-200",
  };

  const typeLabels: Record<string, string> = {
    taxii: "STIX/TAXII 2.1",
    misp: "MISP",
    abusech: "Abuse.ch",
    otx: "AlienVault OTX",
    csv: "CSV",
    json: "JSON",
  };

  return (
    <RoleGuard minimum="analyst" fallback="page">
    <div className="min-h-screen bg-background">
      {!embedded && <SIEMNavigation title="Threat Intelligence Hub" />}

      <div className="container mx-auto py-6 px-4 space-y-6">
        {/* Stats */}
        <div className="grid grid-cols-4 gap-4">
          <Card>
            <CardContent className="pt-6">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-sm text-muted-foreground">Active Feeds</p>
                  <p className="text-3xl font-bold text-blue-600">{feedStats?.active ?? "—"}</p>
                </div>
                <Rss className="h-8 w-8 text-blue-500" />
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="pt-6">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-sm text-muted-foreground">Total IOCs</p>
                  <p className="text-3xl font-bold text-emerald-600">{feedStats === undefined ? "—" : formatNumber(feedStats.totalIocs)}</p>
                </div>
                <Database className="h-8 w-8 text-emerald-500" />
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="pt-6">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-sm text-muted-foreground">IOCs in Database</p>
                  <p className="text-3xl font-bold text-purple-600">{iocTotal}</p>
                </div>
                <Shield className="h-8 w-8 text-purple-500" />
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="pt-6">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-sm text-muted-foreground">Feed Errors</p>
                  <p className={`text-3xl font-bold ${errorFeeds.length > 0 ? "text-red-600" : "text-green-600"}`}>{errorFeeds.length}</p>
                </div>
                {errorFeeds.length > 0 ? <AlertTriangle className="h-8 w-8 text-red-500" /> : <CheckCircle className="h-8 w-8 text-green-500" />}
              </div>
            </CardContent>
          </Card>
        </div>

        {/* Controls */}
        <div className="flex items-center justify-between">
          <h2 className="text-lg font-semibold">Intelligence Feeds</h2>
          {/* Feed create/poll/delete require content_developer server-side
              (POST /api/threat-intel/feeds, /poll, DELETE …/:id); analysts view only. */}
          <ContentDevOnly>
          <div className="flex gap-2">
            <Button
              variant="outline"
              onClick={() => pollMutation.mutate()}
              disabled={pollMutation.isPending}
            >
              {pollMutation.isPending ? (
                <><Loader2 className="h-4 w-4 animate-spin mr-1" /> Polling...</>
              ) : (
                <><RefreshCw className="h-4 w-4 mr-1" /> Poll All Feeds</>
              )}
            </Button>
            <Button onClick={() => setShowAddFeed(true)}>
              <Plus className="h-4 w-4 mr-1" /> Add Feed
            </Button>
          </div>
          </ContentDevOnly>
        </div>

        {/* Feed List */}
        <div className="space-y-3">
          {isLoading ? (
            <div className="flex justify-center py-12"><Loader2 className="h-8 w-8 animate-spin text-muted-foreground" /></div>
          ) : feedsError ? (
            <Card>
              <CardContent className="py-12 text-center text-red-500">
                <p>Failed to load threat feeds. Please refresh the page.</p>
              </CardContent>
            </Card>
          ) : feeds.length === 0 ? (
            <Card>
              <CardContent className="py-12 text-center text-muted-foreground">
                <Globe className="h-12 w-12 mx-auto mb-3 opacity-50" />
                <p className="text-lg font-medium">No Feeds Configured</p>
                <p className="text-sm">Add STIX/TAXII, MISP, abuse.ch, or OTX feeds to start collecting threat intelligence.</p>
              </CardContent>
            </Card>
          ) : feeds.map(feed => (
            <Card key={feed.id} className={feed.status === "error" ? "border-red-300 dark:border-red-800" : ""}>
              <CardContent className="py-4">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-3">
                    <div className={`p-2 rounded-lg ${feed.status === "active" ? "bg-green-100 dark:bg-green-900" : feed.status === "error" ? "bg-red-100 dark:bg-red-900" : "bg-muted"}`}>
                      {feed.status === "active" ? <CheckCircle className="h-5 w-5 text-green-600" /> :
                       feed.status === "error" ? <XCircle className="h-5 w-5 text-red-600" /> :
                       <Clock className="h-5 w-5 text-muted-foreground" />}
                    </div>
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="font-medium">{feed.name}</span>
                        <Badge className={`text-[10px] ${typeColors[feed.type] || typeColors.csv}`}>{typeLabels[feed.type] || (feed.type || 'csv').toUpperCase()}</Badge>
                        {!feed.isEnabled && <Badge variant="outline" className="text-[10px]">Disabled</Badge>}
                      </div>
                      <p className="text-xs text-muted-foreground font-mono mt-0.5">{feed.url}</p>
                      {feed.lastError && <p className="text-xs text-red-600 mt-0.5">{feed.lastError}</p>}
                    </div>
                  </div>
                  <div className="flex items-center gap-4 text-xs text-muted-foreground">
                    <div className="text-right">
                      <p>{formatNumber(feed.iocCount)} IOCs</p>
                      <p>Every {feed.pollIntervalMinutes}min</p>
                    </div>
                    {feed.lastPollAt && (
                      <div className="text-right">
                        <p>Last poll</p>
                        <p>{formatTime(feed.lastPollAt)}</p>
                      </div>
                    )}
                    <ContentDevOnly>
                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={() => { if (confirm(`Delete feed "${feed.name}"? This cannot be undone.`)) deleteFeedMutation.mutate(feed.id); }}
                      disabled={deleteFeedMutation.isPending && deleteFeedMutation.variables === feed.id}
                      className="text-red-600 hover:text-red-700"
                      aria-label={`Delete feed ${feed.name || ''}`.trim()}
                    >
                      {deleteFeedMutation.isPending && deleteFeedMutation.variables === feed.id ? (
                        <Loader2 className="h-4 w-4 animate-spin" />
                      ) : (
                        <Trash2 className="h-4 w-4" />
                      )}
                    </Button>
                    </ContentDevOnly>
                  </div>
                </div>
              </CardContent>
            </Card>
          ))}
        </div>

        {/* Add Feed Dialog */}
        <Dialog open={showAddFeed} onOpenChange={setShowAddFeed}>
          <DialogContent className="max-w-lg">
            <DialogHeader>
              <DialogTitle>Add Threat Intelligence Feed</DialogTitle>
              <DialogDescription>Configure a new IOC feed source</DialogDescription>
            </DialogHeader>
            <div className="space-y-4">
              <div className="space-y-2">
                <label className="text-sm font-medium">Feed Name</label>
                <Input value={newFeed.name} onChange={e => setNewFeed(p => ({ ...p, name: e.target.value }))} placeholder="e.g. AlienVault OTX" />
              </div>
              <div className="space-y-2">
                <label className="text-sm font-medium">Feed Type</label>
                <Select value={newFeed.type} onValueChange={v => setNewFeed(p => ({ ...p, type: v }))}>
                  <SelectTrigger><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="taxii">STIX/TAXII 2.1</SelectItem>
                    <SelectItem value="misp">MISP</SelectItem>
                    <SelectItem value="abusech">abuse.ch</SelectItem>
                    <SelectItem value="otx">AlienVault OTX</SelectItem>
                    <SelectItem value="csv">Custom CSV</SelectItem>
                    <SelectItem value="json">Custom JSON</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-2">
                <label className="text-sm font-medium">URL</label>
                <Input value={newFeed.url} onChange={e => setNewFeed(p => ({ ...p, url: e.target.value }))} placeholder="https://..." />
              </div>
              <div className="space-y-2">
                <label className="text-sm font-medium">API Key (optional)</label>
                <Input value={newFeed.apiKey} onChange={e => setNewFeed(p => ({ ...p, apiKey: e.target.value }))} type="password" placeholder="For authenticated feeds" />
              </div>
              <div className="space-y-2">
                <label className="text-sm font-medium">Poll Interval (minutes)</label>
                <NumberInput value={newFeed.pollIntervalMinutes} onValueChange={v => setNewFeed(p => ({ ...p, pollIntervalMinutes: v }))} fallback={60} />
              </div>
              <div className="flex justify-end gap-2 pt-2">
                <Button variant="outline" onClick={() => setShowAddFeed(false)}>Cancel</Button>
                <Button onClick={() => addFeedMutation.mutate(newFeed)} disabled={!newFeed.name || !newFeed.url || addFeedMutation.isPending}>
                  {addFeedMutation.isPending ? <Loader2 className="h-4 w-4 animate-spin mr-1" /> : <Plus className="h-4 w-4 mr-1" />}
                  Add Feed
                </Button>
              </div>
            </div>
          </DialogContent>
        </Dialog>
      </div>
    </div>
    </RoleGuard>
  );
}
