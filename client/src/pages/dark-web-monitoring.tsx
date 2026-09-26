import { useState } from "react";
import { RoleGuard, AdminOnly } from "@/components/RoleGuard";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { Label } from "@/components/ui/label";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import { cn } from "@/lib/utils";
import SIEMNavigation from "@/components/SIEMNavigation";
import { 
  Eye, 
  Plus,
  AlertTriangle,
  Globe,
  Key,
  Mail,
  Shield,
  Search,
  CheckCircle,
  XCircle,
  Clock,
  Loader2,
  Trash2,
  RefreshCw,
  ExternalLink
} from "lucide-react";

interface MonitoredDomain {
  id: string;
  domain: string;
  isVerified: boolean;
  verificationCode: string;
  verifiedAt: string;
  isActive: boolean;
  lastCheckAt: string;
  nextCheckAt: string;
  checkFrequencyHours: number;
  totalBreachesFound: number;
  totalCredentialsExposed: number;
  alertOnNewBreach: boolean;
  createdAt: string;
}

interface CredentialBreach {
  id: string;
  domainId: string;
  // The plaintext email is never stored (privacy by design) — only its SHA-256 hash.
  emailHash?: string;
  breachSource: string;
  breachDate: string;
  discoveredAt: string;
  dataTypesExposed: string[];
  passwordIncluded: boolean;
  passwordStrength: string;
  severity: string;
  status: string;
  notifiedAt: string;
  resolvedAt: string;
  resolutionNotes: string;
}

interface DarkWebMention {
  id: string;
  mentionType: string;
  sourceType: string;
  sourceName: string;
  content: string;
  matchedKeywords: string[];
  threatLevel: string;
  discoveredAt: string;
  status: string;
  assignedTo: string;
  resolvedAt: string;
}

export default function DarkWebMonitoringPage() {
  const [isAddDomainOpen, setIsAddDomainOpen] = useState(false);
  const [newDomain, setNewDomain] = useState("");
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const { data: domainsData = [], isLoading: domainsLoading, isError: domainsError } = useQuery<MonitoredDomain[]>({
    queryKey: ["/api/credential-monitoring/domains"],
    retry: 1,
  });
  const domains = Array.isArray(domainsData) ? domainsData : [];

  const { data: breachesData = [], isLoading: breachesLoading, isError: breachesError } = useQuery<CredentialBreach[]>({
    queryKey: ["/api/credential-breaches"],
  });
  const breaches = Array.isArray(breachesData) ? breachesData : [];

  const { data: mentionsData = [], isLoading: mentionsLoading, isError: mentionsError } = useQuery<DarkWebMention[]>({
    queryKey: ["/api/dark-web-mentions"],
  });
  const mentions = Array.isArray(mentionsData) ? mentionsData : [];

  // Counted server-side. Both lists cap at 1,000 rows by discovery date, so
  // folding these headline counts over them silently dropped older unresolved
  // breaches and mentions — the very rows that matter most.
  const { data: dwSummary } = useQuery<{
    totalBreaches: number; newBreaches: number; totalMentions: number; criticalMentions: number;
  }>({
    queryKey: ["/api/dark-web/summary"],
  });

  // Both endpoints return up to 1,000 rows; a card per row (with nested badge
  // maps) for two tabs at once is 2,000 heavy DOM subtrees. Cap the render.
  const MAX_RENDERED = 100;
  const visibleBreaches = breaches.slice(0, MAX_RENDERED);
  const visibleMentions = mentions.slice(0, MAX_RENDERED);

  const addDomainMutation = useMutation({
    mutationFn: async (domain: string) => apiJson("/api/credential-monitoring/domains", "POST", { domain }),
    onSuccess: () => {
      toast({ title: "Domain Added", description: "Domain has been added for monitoring" });
      queryClient.invalidateQueries({ queryKey: ["/api/credential-monitoring/domains"] });
      setIsAddDomainOpen(false);
      setNewDomain("");
    },
    onError: (error: any) => {
      toast({ title: "Error", description: error?.message || 'Operation failed', variant: "destructive" });
    },
  });

  const deleteDomainMutation = useMutation({
    mutationFn: async (id: string) => apiJson(`/api/credential-monitoring/domains/${id}`, "DELETE"),
    onSuccess: () => {
      toast({ title: "Domain Removed" });
      queryClient.invalidateQueries({ queryKey: ["/api/credential-monitoring/domains"] });
    },
    onError: (error: any) => {
      toast({ title: "Error", description: error.message || "Failed to remove domain", variant: "destructive" });
    },
  });

  const scanDomainMutation = useMutation({
    // "Refresh breach data" used to only invalidate the client's own cache —
    // it re-read whatever the last scan already found and called that
    // "refreshing", with nothing on the page ever triggering a new check.
    // This is the real manual-scan endpoint (server/routes/featureRoutes.ts),
    // guarded by the shared HIBP circuit breaker, a per-domain cooldown and
    // domain-ownership (DNS) verification.
    mutationFn: async (id: string) => apiJson<{ newBreaches: number }>(`/api/credential-monitoring/domains/${id}/scan`, "POST"),
    onSuccess: (result, id) => {
      const domain = domains.find((d) => d.id === id);
      toast({
        title: "Breach check complete",
        description: `${result.newBreaches} new breach${result.newBreaches === 1 ? "" : "es"} found${domain ? ` for ${domain.domain}` : ""}.`,
      });
      queryClient.invalidateQueries({ queryKey: ["/api/credential-breaches"] });
      queryClient.invalidateQueries({ queryKey: ["/api/credential-monitoring/domains"] });
    },
    onError: (error: any) => {
      toast({ title: "Breach check failed", description: error?.message || "Could not check for new breaches", variant: "destructive" });
    },
  });

  const updateBreachMutation = useMutation({
    mutationFn: async ({ id, status }: { id: string; status: string }) =>
      apiJson(`/api/credential-breaches/${id}`, "PATCH", { status }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/credential-breaches"] });
    },
    onError: (error: any) => {
      toast({ title: "Error", description: error.message || "Failed to update breach status", variant: "destructive" });
    },
  });

  const getSeverityColor = (severity: string) => {
    switch (severity) {
      case "critical": return "bg-red-100 text-red-800 dark:bg-red-900/20 dark:text-red-300";
      case "high": return "bg-orange-100 text-orange-800 dark:bg-orange-900/20 dark:text-orange-300";
      case "medium": return "bg-yellow-100 text-yellow-800 dark:bg-yellow-900/20 dark:text-yellow-300";
      case "low": return "bg-green-100 text-green-800 dark:bg-green-900/20 dark:text-green-300";
      default: return "bg-muted text-foreground";
    }
  };

  const getStatusColor = (status: string) => {
    switch (status) {
      case "new": return "bg-blue-100 text-blue-800";
      case "investigating": return "bg-yellow-100 text-yellow-800";
      case "resolved": return "bg-green-100 text-green-800";
      case "ignored": return "bg-muted text-foreground";
      default: return "bg-muted text-foreground";
    }
  };

  const totalExposedCredentials = domains.reduce((sum, d) => sum + (d.totalCredentialsExposed || 0), 0);
  const totalBreaches = domains.reduce((sum, d) => sum + (d.totalBreachesFound || 0), 0);
  const newBreaches = dwSummary?.newBreaches;
  const criticalMentions = dwSummary?.criticalMentions;

  return (
    <RoleGuard minimum="analyst" fallback="page">
      <div className="min-h-screen bg-background">
        <SIEMNavigation 
          title="Dark Web Monitoring" 
          icon={Eye}
          backTo="/"
        />

        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
          <div className="flex items-center justify-between mb-6">
            <div>
              <h2 className="text-2xl font-bold">Dark Web & Credential Monitoring</h2>
              <p className="text-muted-foreground">Monitor for leaked credentials and dark web mentions of your organization</p>
            </div>
            <AdminOnly><Dialog open={isAddDomainOpen} onOpenChange={setIsAddDomainOpen}>
              <DialogTrigger asChild>
                <Button>
                  <Plus className="h-4 w-4 mr-2" />
                  Add Domain
                </Button>
              </DialogTrigger>
              <DialogContent>
                <DialogHeader>
                  <DialogTitle>Add Domain for Monitoring</DialogTitle>
                </DialogHeader>
                <div className="space-y-4 mt-4">
                  <div className="space-y-2">
                    <Label>Domain Name</Label>
                    <Input
                      placeholder="e.g., company.com"
                      value={newDomain}
                      onChange={(e) => setNewDomain(e.target.value)}
                    />
                  </div>
                  <p className="text-sm text-muted-foreground">
                    We'll monitor this domain for credential leaks in known data breaches and mentions on dark web forums.
                  </p>
                  <Button
                    onClick={() => addDomainMutation.mutate(newDomain)}
                    disabled={!newDomain || addDomainMutation.isPending}
                    className="w-full"
                  >
                    {addDomainMutation.isPending ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <Plus className="h-4 w-4 mr-2" />}
                    Add Domain
                  </Button>
                </div>
              </DialogContent>
            </Dialog></AdminOnly>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-4 gap-4 mb-6">
            <Card>
              <CardContent className="p-4">
                <div className="flex items-center gap-2">
                  <Globe className="h-5 w-5 text-blue-600" />
                  <div>
                    <p className="text-2xl font-bold">{domains.length}</p>
                    <p className="text-sm text-muted-foreground">Monitored Domains</p>
                  </div>
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="p-4">
                <div className="flex items-center gap-2">
                  <Key className="h-5 w-5 text-red-600" />
                  <div>
                    <p className="text-2xl font-bold">{totalExposedCredentials}</p>
                    <p className="text-sm text-muted-foreground">Exposed Credentials</p>
                  </div>
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="p-4">
                <div className="flex items-center gap-2">
                  <AlertTriangle className="h-5 w-5 text-orange-600" />
                  <div>
                    <p className="text-2xl font-bold">{newBreaches ?? "—"}</p>
                    <p className="text-sm text-muted-foreground">New Breaches</p>
                  </div>
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="p-4">
                <div className="flex items-center gap-2">
                  <Eye className="h-5 w-5 text-purple-600" />
                  <div>
                    <p className="text-2xl font-bold">{criticalMentions ?? "—"}</p>
                    <p className="text-sm text-muted-foreground">Critical Mentions</p>
                  </div>
                </div>
              </CardContent>
            </Card>
          </div>

          <Tabs defaultValue="domains" className="space-y-4">
            <TabsList>
              <TabsTrigger value="domains">Monitored Domains</TabsTrigger>
              <TabsTrigger value="breaches">Credential Breaches</TabsTrigger>
              <TabsTrigger value="mentions">Dark Web Mentions</TabsTrigger>
            </TabsList>

            <TabsContent value="domains" className="space-y-4">
              {domainsLoading ? (
                <div className="flex items-center justify-center py-12">
                  <Loader2 className="h-8 w-8 animate-spin" />
                </div>
              ) : domainsError ? (
                <Card>
                  <CardContent className="p-12 text-center">
                    <AlertTriangle className="h-12 w-12 mx-auto text-red-400 mb-4" />
                    <h3 className="text-lg font-medium mb-2">Failed to Load Domains</h3>
                    <p className="text-muted-foreground">Check your connection and try refreshing the page.</p>
                  </CardContent>
                </Card>
              ) : domains.length === 0 ? (
                <Card>
                  <CardContent className="p-12 text-center">
                    <Globe className="h-12 w-12 mx-auto text-muted-foreground mb-4" />
                    <h3 className="text-lg font-medium mb-2">No Domains Monitored</h3>
                    <p className="text-muted-foreground mb-4">Add your company domains to monitor for credential leaks</p>
                    <Button onClick={() => setIsAddDomainOpen(true)}>
                      <Plus className="h-4 w-4 mr-2" />
                      Add Domain
                    </Button>
                  </CardContent>
                </Card>
              ) : (
                <div className="grid gap-4">
                  {domains.map((domain) => (
                    <Card key={domain.id}>
                      <CardContent className="p-6">
                        <div className="flex items-center justify-between">
                          <div className="flex items-center gap-4">
                            <div className={`p-3 rounded-lg ${domain.isVerified ? "bg-green-100" : "bg-yellow-100"}`}>
                              {domain.isVerified ? (
                                <CheckCircle className="h-6 w-6 text-green-600" />
                              ) : (
                                <Clock className="h-6 w-6 text-yellow-600" />
                              )}
                            </div>
                            <div>
                              <h3 className="text-lg font-semibold">{domain.domain}</h3>
                              <p className="text-sm text-muted-foreground">
                                {domain.isVerified ? "Verified" : "Pending verification"} • 
                                Checks every {domain.checkFrequencyHours}h
                              </p>
                            </div>
                          </div>
                          <div className="flex items-center gap-6">
                            <div className="text-center">
                              <p className="text-2xl font-bold text-red-600">{domain.totalCredentialsExposed}</p>
                              <p className="text-xs text-muted-foreground">Exposed</p>
                            </div>
                            <div className="text-center">
                              <p className="text-2xl font-bold">{domain.totalBreachesFound}</p>
                              <p className="text-xs text-muted-foreground">Breaches</p>
                            </div>
                            <div className="flex gap-2">
                              <Button
                                variant="outline"
                                size="sm"
                                aria-label="Refresh breach data"
                                title="Refresh breach data"
                                disabled={scanDomainMutation.isPending && scanDomainMutation.variables === domain.id}
                                onClick={() => scanDomainMutation.mutate(domain.id)}
                              >
                                <RefreshCw className={cn("h-4 w-4", scanDomainMutation.isPending && scanDomainMutation.variables === domain.id && "animate-spin")} />
                              </Button>
                              <AdminOnly>
                                <Button
                                  variant="ghost"
                                  size="sm"
                                  onClick={() => { if (confirm(`Delete monitored domain "${domain.domain}"? This cannot be undone.`)) deleteDomainMutation.mutate(domain.id); }}
                                  disabled={deleteDomainMutation.isPending && deleteDomainMutation.variables === domain.id}
                                  aria-label="Remove monitored domain"
                                  title="Remove domain"
                                >
                                  {deleteDomainMutation.isPending && deleteDomainMutation.variables === domain.id ? (
                                    <Loader2 className="h-4 w-4 animate-spin text-red-600" />
                                  ) : (
                                    <Trash2 className="h-4 w-4 text-red-600" />
                                  )}
                                </Button>
                              </AdminOnly>
                            </div>
                          </div>
                        </div>
                        {domain.lastCheckAt && !isNaN(new Date(domain.lastCheckAt).getTime()) && (
                          <p className="text-xs text-muted-foreground mt-4">
                            Last checked: {new Date(domain.lastCheckAt).toLocaleString()}
                          </p>
                        )}
                      </CardContent>
                    </Card>
                  ))}
                </div>
              )}
            </TabsContent>

            <TabsContent value="breaches" className="space-y-4">
              {breachesLoading ? (
                <div className="flex items-center justify-center py-12">
                  <Loader2 className="h-8 w-8 animate-spin" />
                </div>
              ) : breachesError ? (
                <Card>
                  <CardContent className="p-12 text-center">
                    <AlertTriangle className="h-12 w-12 mx-auto text-red-500 mb-4" />
                    <h3 className="text-lg font-medium mb-2">Failed to Load Breaches</h3>
                    <p className="text-muted-foreground">Could not fetch credential breach data. Please refresh and try again.</p>
                  </CardContent>
                </Card>
              ) : breaches.length === 0 ? (
                <Card>
                  <CardContent className="p-12 text-center">
                    <Shield className="h-12 w-12 mx-auto text-green-600 mb-4" />
                    <h3 className="text-lg font-medium mb-2">No Breaches Found</h3>
                    <p className="text-muted-foreground">No credential breaches detected for your monitored domains</p>
                  </CardContent>
                </Card>
              ) : (
                <div className="space-y-4">
                  {visibleBreaches.map((breach) => (
                    <Card key={breach.id}>
                      <CardContent className="p-6">
                        <div className="flex items-start justify-between">
                          <div className="flex items-start gap-4">
                            <div className="p-2 bg-red-100 dark:bg-red-900/20 rounded-lg">
                              <Mail className="h-5 w-5 text-red-600" />
                            </div>
                            <div>
                              <div className="flex items-center gap-2 mb-1">
                                <h3 className="font-semibold font-mono">{breach.emailHash ? `${breach.emailHash.slice(0, 16)}…` : "Monitored account"}</h3>
                                <Badge className={getSeverityColor(breach.severity)}>{breach.severity}</Badge>
                                <Badge className={getStatusColor(breach.status)}>{breach.status}</Badge>
                              </div>
                              <p className="text-sm text-muted-foreground mb-2">
                                Found in: <strong>{breach.breachSource}</strong>
                                {breach.breachDate && !isNaN(new Date(breach.breachDate).getTime()) && ` • Breach date: ${new Date(breach.breachDate).toLocaleDateString()}`}
                              </p>
                              <div className="flex flex-wrap gap-2">
                                {breach.dataTypesExposed?.map((type, idx) => (
                                  <Badge key={type ?? idx} variant="outline" className="text-xs">
                                    {type}
                                  </Badge>
                                ))}
                  {breaches.length > visibleBreaches.length && (
                    <div className="rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-sm text-amber-700 dark:text-amber-400">
                      Showing the first {visibleBreaches.length} of {breaches.length} breaches.
                    </div>
                  )}
                                {breach.passwordIncluded && (
                                  <Badge variant="destructive" className="text-xs">
                                    Password Exposed
                                  </Badge>
                                )}
                              </div>
                            </div>
                          </div>
                          <div className="flex gap-2">
                            {breach.status === "new" && (
                              <>
                                <Button 
                                  variant="outline" 
                                  size="sm"
                                  onClick={() => updateBreachMutation.mutate({ id: breach.id, status: "investigating" })}
                                 disabled={updateBreachMutation.isPending}>
                                  Investigate
                                </Button>
                                <Button 
                                  variant="ghost" 
                                  size="sm"
                                  onClick={() => updateBreachMutation.mutate({ id: breach.id, status: "resolved" })}
                                 disabled={updateBreachMutation.isPending}>
                                  Resolve
                                </Button>
                              </>
                            )}
                          </div>
                        </div>
                        <p className="text-xs text-muted-foreground mt-3">
                          Discovered: {breach.discoveredAt && !isNaN(new Date(breach.discoveredAt).getTime()) ? new Date(breach.discoveredAt).toLocaleString() : "—"}
                        </p>
                      </CardContent>
                    </Card>
                  ))}
                </div>
              )}
            </TabsContent>

            <TabsContent value="mentions" className="space-y-4">
              {mentionsLoading ? (
                <div className="flex items-center justify-center py-12">
                  <Loader2 className="h-8 w-8 animate-spin" />
                </div>
              ) : mentionsError ? (
                <Card>
                  <CardContent className="p-12 text-center">
                    <AlertTriangle className="h-12 w-12 mx-auto text-red-500 mb-4" />
                    <h3 className="text-lg font-medium mb-2">Failed to Load Mentions</h3>
                    <p className="text-muted-foreground">Could not fetch dark web mention data. Please refresh and try again.</p>
                  </CardContent>
                </Card>
              ) : mentions.length === 0 ? (
                <Card>
                  <CardContent className="p-12 text-center">
                    <Eye className="h-12 w-12 mx-auto text-muted-foreground mb-4" />
                    <h3 className="text-lg font-medium mb-2">No Dark Web Mentions</h3>
                    <p className="text-muted-foreground">No mentions of your organization found on monitored dark web sources</p>
                  </CardContent>
                </Card>
              ) : (
                <div className="space-y-4">
                  {visibleMentions.map((mention) => (
                    <Card key={mention.id}>
                      <CardContent className="p-6">
                        <div className="flex items-start justify-between">
                          <div>
                            <div className="flex items-center gap-2 mb-2">
                              <Badge variant="outline">{mention.mentionType}</Badge>
                              <Badge variant="secondary">{mention.sourceType}</Badge>
                              <Badge className={getSeverityColor(mention.threatLevel)}>{mention.threatLevel}</Badge>
                              <Badge className={getStatusColor(mention.status)}>{mention.status}</Badge>
                            </div>
                            <p className="text-sm mb-2">{mention.content}</p>
                            <div className="flex items-center gap-4 text-xs text-muted-foreground">
                              <span>Source: {mention.sourceName || "Unknown"}</span>
                              <span>Discovered: {mention.discoveredAt && !isNaN(new Date(mention.discoveredAt).getTime()) ? new Date(mention.discoveredAt).toLocaleString() : "—"}</span>
                            </div>
                            {mention.matchedKeywords?.length > 0 && (
                              <div className="flex gap-1 mt-2">
                                {mention.matchedKeywords.map((keyword, idx) => (
                                  <Badge key={keyword ?? idx} variant="outline" className="text-xs">
                                    {keyword}
                                  </Badge>
                                ))}
                  {mentions.length > visibleMentions.length && (
                    <div className="rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-sm text-amber-700 dark:text-amber-400">
                      Showing the first {visibleMentions.length} of {mentions.length} mentions.
                    </div>
                  )}
                              </div>
                            )}
                          </div>
                          <Button
                            variant="outline"
                            size="sm"
                            onClick={() =>
                              toast({
                                title: `${mention.mentionType} — ${mention.threatLevel} threat`,
                                description: `Source: ${mention.sourceName || "Unknown"} (${mention.sourceType}) • Status: ${mention.status}${mention.assignedTo ? ` • Assigned to ${mention.assignedTo}` : ""}\n${mention.content}`,
                              })
                            }
                          >
                            <ExternalLink className="h-4 w-4 mr-1" />
                            Details
                          </Button>
                        </div>
                      </CardContent>
                    </Card>
                  ))}
                </div>
              )}
            </TabsContent>
          </Tabs>
        </div>
      </div>
    </RoleGuard>
  );
}