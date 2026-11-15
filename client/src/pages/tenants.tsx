import { useMemo, useState } from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Badge } from "@/components/ui/badge";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { Switch } from "@/components/ui/switch";
import { Slider } from "@/components/ui/slider";
import { useToast } from "@/hooks/use-toast";
import { useForm } from "react-hook-form";
import { Form, FormControl, FormDescription, FormField, FormItem, FormLabel, FormMessage } from "@/components/ui/form";
import type { Tenant, InsertTenant } from "@shared/schema";
import { lazyZodResolver } from "@/lib/lazyZodResolver";
import { apiJson } from "@/lib/queryClient";
import { Building2, Mail, Shield, AlertTriangle, Users, Settings, ArrowLeft, Target, Calendar, Clock, Database, FileText, Brain, Bell, Archive, Plus, ChevronDown, ChevronUp } from "lucide-react";
import { Link } from "wouter";
import { EmbeddableHeader } from "@/components/layout/Embeddable";
import { PageContainer } from "@/components/layout/PageContainer";
import type { RetentionPolicy } from "@shared/schema";
import { RoleGuard } from "@/components/RoleGuard";
import { formatDate, formatNumber } from "@/lib/clock";

const formatDays = (days: number) => {
  if (days >= 365) {
    const years = Math.floor(days / 365);
    const remainingDays = days % 365;
    if (remainingDays === 0) return `${years}y`;
    return `${years}y ${remainingDays}d`;
  }
  return `${days}d`;
};

// The effective policy arrives as a PROP, resolved for every tenant in one
// request by the page. This card used to fetch its own with
// useQuery(['/api/retention-policies/tenant', tenant.id]) — one HTTP round trip
// and up to two database queries per card, so painting a 79-tenant page took 79
// of its 87 requests and blocked the main thread for 572ms (a 318ms freeze)
// against a backend answering each call in under 50ms.
function TenantRetentionSection({ tenant, tenantPolicy }: { tenant: Tenant; tenantPolicy: RetentionPolicy | null }) {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [expanded, setExpanded] = useState(false);
  const [showAssign, setShowAssign] = useState(false);

  const { data: allPolicies = [] } = useQuery<RetentionPolicy[]>({
    queryKey: ['/api/retention-policies'],
    enabled: showAssign,
  });

  const assignMutation = useMutation({
    mutationFn: async (policyData: any) => {
      // Send the target tenantId (the card's tenant). Previously it was stripped
      // here and the server scoped the policy to the REQUESTER's context tenant, so
      // a superadmin assigning from Tenant B's card created a policy for whatever
      // tenant was selected in the top bar (or their own) — Tenant B stayed "No
      // Policy" while the toast falsely claimed success. The server only honors an
      // explicit tenantId for superadmins; for other admins it's ignored (their own
      // tenant is used), so this can't be abused for cross-tenant assignment.
      return apiJson<RetentionPolicy>('/api/retention-policies', 'POST', policyData);
    },
    onSuccess: () => {
      // Invalidate the batch the page reads from — invalidating the retired
      // per-tenant key would leave the card showing the old policy after a
      // successful assign.
      queryClient.invalidateQueries({ queryKey: ['/api/retention-policies/effective'] });
      queryClient.invalidateQueries({ queryKey: ['/api/retention-policies'] });
      toast({ title: "Success", description: `Retention policy assigned to ${tenant.name}` });
      setShowAssign(false);
    },
    onError: (error: any) => {
      toast({ title: "Error", description: error?.message || 'Operation failed', variant: "destructive" });
    },
  });

  const isInherited = tenantPolicy && !tenantPolicy.tenantId;

  return (
    <div className="space-y-2 pt-3 border-t">
      <div
        className="flex items-center justify-between cursor-pointer"
        onClick={() => setExpanded(!expanded)}
      >
        <Label className="text-sm font-medium flex items-center gap-2 cursor-pointer">
          <Calendar className="h-4 w-4" />
          Data Retention
        </Label>
        <div className="flex items-center gap-2">
          {tenantPolicy ? (
            <Badge variant="outline" className={`text-xs ${isInherited ? 'border-border text-muted-foreground' : 'border-cyan-500 text-cyan-600 dark:text-cyan-400'}`}>
              {isInherited ? 'Global Default' : tenantPolicy.name}
            </Badge>
          ) : (
            <Badge variant="outline" className="text-xs border-yellow-500 text-yellow-400">
              No Policy
            </Badge>
          )}
          {expanded ? <ChevronUp className="h-4 w-4 text-muted-foreground" /> : <ChevronDown className="h-4 w-4 text-muted-foreground" />}
        </div>
      </div>

      {expanded && (
        <div className="space-y-3 pt-2">
          {tenantPolicy ? (
            <>
              <div className="grid grid-cols-3 gap-2 text-xs">
                <div className="flex items-center gap-1 text-muted-foreground">
                  <Shield className="h-3 w-3" /> IOCs: <span className="text-foreground font-medium">{formatDays(tenantPolicy.iocRetentionDays || 90)}</span>
                </div>
                <div className="flex items-center gap-1 text-muted-foreground">
                  <Database className="h-3 w-3" /> Logs: <span className="text-foreground font-medium">{formatDays(tenantPolicy.logRetentionDays || 90)}</span>
                </div>
                <div className="flex items-center gap-1 text-muted-foreground">
                  <Bell className="h-3 w-3" /> Alerts: <span className="text-foreground font-medium">{formatDays(tenantPolicy.alertRetentionDays || 180)}</span>
                </div>
                <div className="flex items-center gap-1 text-muted-foreground">
                  <AlertTriangle className="h-3 w-3" /> Offenses: <span className="text-foreground font-medium">{formatDays(tenantPolicy.offenseRetentionDays || 365)}</span>
                </div>
                <div className="flex items-center gap-1 text-muted-foreground">
                  <FileText className="h-3 w-3" /> Reports: <span className="text-foreground font-medium">{formatDays(tenantPolicy.reportRetentionDays || 730)}</span>
                </div>
                <div className="flex items-center gap-1 text-muted-foreground">
                  <Brain className="h-3 w-3" /> AI: <span className="text-foreground font-medium">{formatDays(tenantPolicy.aiInsightRetentionDays || 365)}</span>
                </div>
              </div>
              <div className="flex items-center gap-2 text-xs">
                {tenantPolicy.complianceMode && (
                  <Badge variant="outline" className="text-xs">
                    {tenantPolicy.complianceMode}
                  </Badge>
                )}
                {tenantPolicy.autoDeleteEnabled && (
                  <Badge variant="outline" className="text-xs border-red-500/30 text-red-400">
                    Auto-Delete
                  </Badge>
                )}
              </div>
            </>
          ) : (
            <p className="text-xs text-muted-foreground">No retention policy configured</p>
          )}

          <div className="flex gap-2">
            <Button
              size="sm"
              variant="outline"
              className="text-xs h-7"
              onClick={(e) => { e.stopPropagation(); setShowAssign(!showAssign); }}
            >
              <Settings className="h-3 w-3 mr-1" />
              {tenantPolicy && !isInherited ? 'Change Policy' : 'Assign Policy'}
            </Button>
            <Button asChild size="sm" variant="ghost" className="text-xs h-7 text-cyan-400">
              <Link href="/retention-settings" onClick={(e) => e.stopPropagation()}>
                <Calendar className="h-3 w-3 mr-1" /> Manage All
              </Link>
            </Button>
          </div>

          {showAssign && (
            <div className="p-3 bg-muted/50 rounded-lg space-y-3">
              <p className="text-xs text-muted-foreground font-medium">Quick Assign Retention Policy:</p>
              <div className="space-y-2">
                {[
                  { name: 'HIPAA Compliant', mode: 'HIPAA', ioc: 730, offense: 2555, log: 2555, alert: 2555, report: 2555, ai: 2555 },
                  { name: 'SOC 2 Standard', mode: 'SOC2', ioc: 365, offense: 365, log: 365, alert: 365, report: 730, ai: 365 },
                  { name: 'PCI-DSS', mode: 'PCI-DSS', ioc: 365, offense: 365, log: 365, alert: 365, report: 365, ai: 365 },
                  { name: 'GDPR Minimal', mode: 'GDPR', ioc: 90, offense: 180, log: 90, alert: 90, report: 365, ai: 180 },
                  { name: 'Standard (90 days)', mode: '', ioc: 90, offense: 365, log: 90, alert: 180, report: 730, ai: 365 },
                ].map((preset) => (
                  <Button
                    key={preset.name}
                    size="sm"
                    variant="ghost"
                    className="w-full justify-start text-xs h-8 text-foreground/80 hover:text-foreground"
                    disabled={assignMutation.isPending}
                    onClick={(e) => {
                      e.stopPropagation();
                      assignMutation.mutate({
                        tenantId: tenant.id,
                        name: `${tenant.name} - ${preset.name}`,
                        description: `Auto-assigned ${preset.mode || 'Standard'} policy for ${tenant.name}`,
                        isDefault: false,
                        iocRetentionDays: preset.ioc,
                        offenseRetentionDays: preset.offense,
                        logRetentionDays: preset.log,
                        alertRetentionDays: preset.alert,
                        reportRetentionDays: preset.report,
                        aiInsightRetentionDays: preset.ai,
                        autoDeleteEnabled: preset.mode === 'GDPR',
                        complianceMode: preset.mode || null,
                      });
                    }}
                  >
                    <Archive className="h-3 w-3 mr-2" />
                    {preset.name}
                    {preset.mode && (
                      <Badge variant="outline" className="ml-auto text-[10px] h-4 px-1">
                        {preset.mode}
                      </Badge>
                    )}
                  </Button>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

/** `embedded` — rendered as a tab of a combined screen (components/layout/TabbedScreen.tsx): no page header of its own. */
export default function TenantsPage({ embedded = false }: { embedded?: boolean } = {}) {
  const [open, setOpen] = useState(false);
  const [localThresholds, setLocalThresholds] = useState<Record<string, number>>({});
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const { data: tenants, isLoading, isError: tenantsError } = useQuery<Tenant[]>({
    queryKey: ["/api/tenants"],
  });

  const { data: tenantHealth = [] } = useQuery<any[]>({
    queryKey: ["/api/tenants/health"],
    refetchInterval: 60000,
  });

  // The banner numbers are estate-wide and must NOT be folded over tenantHealth —
  // that list caps at 500 tenants, so "Total Tenants" topped out at 500 and the
  // offense sums covered an arbitrary 500-tenant subset. Counted in SQL instead.
  const { data: healthSummary } = useQuery<{
    totalTenants: number; openOffenses: number; criticalOffenses: number; healthyTenants: number;
  }>({
    queryKey: ["/api/tenants/health/summary"],
    refetchInterval: 60000,
  });

  // One request for every visible tenant's effective policy, keyed by tenant id.
  // The server resolves precedence with the same helpers the single-tenant
  // reader and the retention engines use, so the card cannot disagree with what
  // actually gets enforced.
  const { data: effectivePolicies = {} } = useQuery<Record<string, RetentionPolicy | null>>({
    queryKey: ["/api/retention-policies/effective"],
  });

  const getHealthData = (tenantId: string) =>
    tenantHealth.find((h: any) => h.tenantId === tenantId);

  // Cap what reaches the DOM. Every tenant card is a full control panel — a
  // threshold slider, switches, badges, the retention section, ~10 inline SVG
  // icons — about 89 DOM nodes each. /api/tenants returns up to 500, and
  // mapping them all built 7,031 of the page's 7,917 nodes and 810 SVGs in one
  // commit: measured 572ms of main-thread blocking with a single 318ms freeze
  // on 79 tenants, before a single card could be interacted with.
  //
  // A page size that is a multiple of the 3-column grid keeps the last row full.
  const TENANTS_PAGE = 24;
  const [tenantsShown, setTenantsShown] = useState(TENANTS_PAGE);
  const [tenantSearch, setTenantSearch] = useState("");

  // Search runs over EVERY tenant, not just the rendered window — otherwise
  // capping the list would hide tenants the operator can no longer reach.
  const filteredTenants = useMemo(() => {
    const q = tenantSearch.trim().toLowerCase();
    const all = tenants ?? [];
    if (!q) return all;
    return all.filter((t) =>
      (t.name ?? "").toLowerCase().includes(q) ||
      (t.contactEmail ?? "").toLowerCase().includes(q) ||
      (t.id ?? "").toLowerCase().includes(q));
  }, [tenants, tenantSearch]);
  const visibleTenants = filteredTenants.slice(0, tenantsShown);

  const form = useForm<InsertTenant>({
    resolver: lazyZodResolver<InsertTenant>(() => import("@shared/schema").then((m) => m.insertTenantSchema)),
    defaultValues: {
      name: "",
      contactEmail: "",
      alertThreshold: "high",
      emailEnabled: true,
      autoOffenseThreshold: 8.0,
    },
  });

  const createTenantMutation = useMutation({
    mutationFn: async (data: InsertTenant) => {
      return apiJson<Tenant>("/api/tenants", "POST", data);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/tenants"] });
      // The MSSP banner above the cards is derived from /api/tenants/health, a
      // DIFFERENT query, and only /api/tenants was invalidated here. So the new
      // tenant's card appeared while "Total Tenants" kept the previous count —
      // three cards over a banner reading 2 — until something else happened to
      // refetch health. The Build 57 extended audit reproduced that on every
      // create (EXT-003, EXT-007) and confirmed the server was right all along:
      // GET /api/tenants and the health aggregate both already included the new
      // tenant (EXT-004, EXT-009). A page that renders a summary has to
      // invalidate the query the summary is computed from, not only the one its
      // list is.
      queryClient.invalidateQueries({ queryKey: ["/api/tenants/health"] });
      void queryClient.invalidateQueries({ queryKey: ["/api/tenants/health/summary"] });
      toast({
        title: "Success",
        description: "Tenant created successfully",
      });
      setOpen(false);
      form.reset();
    },
    onError: (error: any) => {
      toast({
        title: "Error",
        description: error.message || "Failed to create tenant",
        variant: "destructive",
      });
    },
  });

  const updateTenantMutation = useMutation({
    mutationFn: async ({ id, data }: { id: string; data: Partial<Tenant> }) => {
      return apiJson<Tenant>(`/api/tenants/${id}`, "PATCH", data);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/tenants"] });
      // Same banner, same reason: an edit that changes a tenant's plan, quota or
      // active state moves the health aggregate too.
      queryClient.invalidateQueries({ queryKey: ["/api/tenants/health"] });
      void queryClient.invalidateQueries({ queryKey: ["/api/tenants/health/summary"] });
      toast({
        title: "Success",
        description: "Tenant updated successfully",
      });
    },
    onError: (error: any) => {
      toast({
        title: "Error",
        description: error.message || "Failed to update tenant",
        variant: "destructive",
      });
    },
  });

  const onSubmit = (data: InsertTenant) => {
    createTenantMutation.mutate(data);
  };

  const toggleEmailNotifications = (tenantId: string, enabled: boolean) => {
    updateTenantMutation.mutate({
      id: tenantId,
      data: { emailEnabled: enabled },
    });
  };

  const updateAlertThreshold = (tenantId: string, threshold: string) => {
    updateTenantMutation.mutate({
      id: tenantId,
      data: { alertThreshold: threshold },
    });
  };

  const updateOffenseThreshold = (tenantId: string, threshold: number) => {
    updateTenantMutation.mutate({
      id: tenantId,
      data: { autoOffenseThreshold: threshold },
    });
  };

  const getSeverityColor = (severity: string) => {
    switch (severity) {
      case "critical": return "bg-red-100 text-red-800 dark:bg-red-900 dark:text-red-200";
      case "high": return "bg-orange-100 text-orange-800 dark:bg-orange-900 dark:text-orange-200";
      case "medium": return "bg-yellow-100 text-yellow-800 dark:bg-yellow-900 dark:text-yellow-200";
      case "low": return "bg-blue-100 text-blue-800 dark:bg-blue-900 dark:text-blue-200";
      default: return "bg-muted text-muted-foreground";
    }
  };

  if (tenantsError) {
    return (
      <div className="text-center py-8 text-red-500">
        <p>Failed to load tenants. Please refresh the page.</p>
      </div>
    );
  }

  if (isLoading) {
    return (
      <div className="container mx-auto py-6 space-y-6">
        <div className="flex items-center justify-between mb-6">
          <h1 className="text-3xl font-bold text-foreground">Tenant Management</h1>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
          {[...Array(3)].map((_, i) => (
            <Card key={i} className="animate-pulse">
              <CardHeader>
                <div className="h-4 bg-muted rounded w-3/4"></div>
                <div className="h-3 bg-muted rounded w-1/2"></div>
              </CardHeader>
              <CardContent>
                <div className="space-y-2">
                  <div className="h-3 bg-muted rounded"></div>
                  <div className="h-3 bg-muted rounded w-2/3"></div>
                </div>
              </CardContent>
            </Card>
          ))}
        </div>
      </div>
    );
  }

  return (
    <RoleGuard minimum="admin" fallback="page">
    <div>
      <EmbeddableHeader embedded={embedded} 
        title="Tenant Management" 
        icon={Building2}
        backTo="/"
      >
        {/* Parent tenants and their children — the MSSP hierarchy. */}
        <Button asChild variant="outline" size="sm" data-testid="link-tenant-overview">
          <Link href="/tenants/overview">Tenant Overview</Link>
        </Button>
        {/* Creating a tenant is superadmin-only server-side (POST /api/tenants
            enforces an inline superadmin check); a plain tenant admin who saw this
            got a hard 403 on submit. */}
        <RoleGuard minimum="superadmin" fallback={null}>
        <Dialog open={open} onOpenChange={setOpen}>
          <DialogTrigger asChild>
            <Button data-testid="button-add-tenant">
              <Users className="h-4 w-4 mr-2" />
              Add Tenant
            </Button>
          </DialogTrigger>
          <DialogContent className="sm:max-w-[525px]">
            <DialogHeader>
              <DialogTitle>Create New Tenant</DialogTitle>
              <DialogDescription>
                Add a new organization to the security monitoring platform
              </DialogDescription>
            </DialogHeader>
            
            <Form {...form}>
              <form onSubmit={form.handleSubmit(onSubmit)} className="space-y-4">
                <FormField
                  control={form.control}
                  name="name"
                  render={({ field }) => (
                    <FormItem>
                      <FormLabel>Organization Name</FormLabel>
                      <FormControl>
                        <Input placeholder="Acme Corporation" {...field} />
                      </FormControl>
                      <FormMessage />
                    </FormItem>
                  )}
                />
                
                {/* Forwarder agent IDs are no longer entered here: the server
                    generates UUID upload credentials at creation, and they are
                    managed under Log Sources → Forwarders with the rest of the
                    ingest configuration. */}
                <FormField
                  control={form.control}
                  name="contactEmail"
                  render={({ field }) => (
                    <FormItem>
                      <FormLabel>Contact Email</FormLabel>
                      <FormControl>
                        <Input type="email" placeholder="security@acme.com" {...field} />
                      </FormControl>
                      <FormDescription>
                        Email address for security alerts and reports
                      </FormDescription>
                      <FormMessage />
                    </FormItem>
                  )}
                />
                
                <FormField
                  control={form.control}
                  name="alertThreshold"
                  render={({ field }) => (
                    <FormItem>
                      <FormLabel>Alert Threshold</FormLabel>
                      <Select onValueChange={field.onChange} defaultValue={field.value}>
                        <FormControl>
                          <SelectTrigger>
                            <SelectValue placeholder="Select alert threshold" />
                          </SelectTrigger>
                        </FormControl>
                        <SelectContent>
                          <SelectItem value="critical">Critical Only</SelectItem>
                          <SelectItem value="high">High & Above</SelectItem>
                          <SelectItem value="medium">Medium & Above</SelectItem>
                          <SelectItem value="low">All Alerts</SelectItem>
                        </SelectContent>
                      </Select>
                      <FormDescription>
                        Minimum severity level for email notifications
                      </FormDescription>
                      <FormMessage />
                    </FormItem>
                  )}
                />
                
                <FormField
                  control={form.control}
                  name="autoOffenseThreshold"
                  render={({ field }) => (
                    <FormItem>
                      <FormLabel>Auto-Offense Threshold (1-10 Scale)</FormLabel>
                      <FormControl>
                        <div className="px-3 py-2">
                          <div className="flex items-center justify-between mb-2">
                            <span className="text-sm text-muted-foreground">Low (1)</span>
                            <span className="text-lg font-semibold text-blue-600 dark:text-blue-400">
                              {field.value?.toFixed(1)}
                            </span>
                            <span className="text-sm text-muted-foreground">High (10)</span>
                          </div>
                          <Slider
                            min={1}
                            max={10}
                            step={0.5}
                            value={[field.value || 8.0]}
                            onValueChange={(values) => field.onChange(values[0])}
                            className="w-full"
                            data-testid="slider-auto-offense-threshold"
                          />
                        </div>
                      </FormControl>
                      <FormDescription>
                        Automatically create offenses when threat scores reach this level
                      </FormDescription>
                      <FormMessage />
                    </FormItem>
                  )}
                />
                
                <FormField
                  control={form.control}
                  name="emailEnabled"
                  render={({ field }) => (
                    <FormItem className="flex flex-row items-center justify-between rounded-lg border p-4">
                      <div className="space-y-0.5">
                        <FormLabel className="text-base">Email Notifications</FormLabel>
                        <FormDescription>
                          Send automated threat alerts via email
                        </FormDescription>
                      </div>
                      <FormControl>
                        <Switch
                          checked={Boolean(field.value)}
                          onCheckedChange={field.onChange}
                          aria-label="Email notifications"
                        />
                      </FormControl>
                    </FormItem>
                  )}
                />

                <FormField
                  control={form.control}
                  name="apiQuotaPerMinute"
                  render={({ field }) => (
                    <FormItem>
                      <FormLabel>API Quota (requests/minute)</FormLabel>
                      <FormControl>
                        <Input
                          type="number"
                          min={0}
                          placeholder="1000"
                          value={field.value ?? ""}
                          onChange={(e) => {
                            const v = e.target.value;
                            field.onChange(v === "" ? null : parseInt(v, 10));
                          }}
                          data-testid="input-api-quota"
                        />
                      </FormControl>
                      <FormDescription>
                        Per-tenant API rate limit. Blank uses the system default (1000/min). Set to 0 for unlimited (trusted internal tenants).
                      </FormDescription>
                      <FormMessage />
                    </FormItem>
                  )}
                />

                <DialogFooter>
                  <Button type="submit" disabled={createTenantMutation.isPending}>
                    {createTenantMutation.isPending ? "Creating..." : "Create Tenant"}
                  </Button>
                </DialogFooter>
              </form>
            </Form>
          </DialogContent>
        </Dialog>
        </RoleGuard>
      </EmbeddableHeader>

      <PageContainer wide>
        {/* MSSP Health Overview Banner */}
        {tenantHealth.length > 0 && (
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-2">
            <Card className="border-l-4 border-blue-500">
              <CardContent className="pt-4 pb-3">
                <p className="text-xs text-muted-foreground uppercase tracking-wide">Total Tenants</p>
                <p className="text-3xl font-bold text-foreground">{healthSummary?.totalTenants ?? "—"}</p>
              </CardContent>
            </Card>
            <Card className={`border-l-4 ${tenantHealth.some((h: any) => h.status === 'critical') ? 'border-red-500' : 'border-green-500'}`}>
              <CardContent className="pt-4 pb-3">
                <p className="text-xs text-muted-foreground uppercase tracking-wide">Critical Offenses</p>
                <p className="text-3xl font-bold text-red-600 dark:text-red-400">
                  {healthSummary?.criticalOffenses ?? "—"}
                </p>
              </CardContent>
            </Card>
            <Card className="border-l-4 border-orange-500">
              <CardContent className="pt-4 pb-3">
                <p className="text-xs text-muted-foreground uppercase tracking-wide">Open Offenses</p>
                <p className="text-3xl font-bold text-orange-600 dark:text-orange-400">
                  {healthSummary?.openOffenses ?? "—"}
                </p>
              </CardContent>
            </Card>
            <Card className="border-l-4 border-purple-500">
              <CardContent className="pt-4 pb-3">
                <p className="text-xs text-muted-foreground uppercase tracking-wide">Healthy Tenants</p>
                <p className="text-3xl font-bold text-green-600 dark:text-green-400">
                  {healthSummary?.healthyTenants ?? "—"}
                </p>
              </CardContent>
            </Card>
          </div>
        )}
        {(tenants?.length ?? 0) > TENANTS_PAGE && (
          <div className="flex items-center gap-3">
            <Input
              value={tenantSearch}
              onChange={(e) => { setTenantSearch(e.target.value); setTenantsShown(TENANTS_PAGE); }}
              placeholder="Search tenants by name, contact or id…"
              className="max-w-sm"
              data-testid="input-tenant-search"
            />
            <span className="text-sm text-muted-foreground">
              {filteredTenants.length} of {tenants?.length ?? 0} tenants
            </span>
          </div>
        )}
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
          {visibleTenants.map((tenant) => {
            const health = getHealthData(tenant.id);
            return (
          <Card key={tenant.id} className={`hover:shadow-lg transition-shadow ${health?.status === 'critical' ? 'ring-2 ring-red-500 ring-offset-1' : health?.status === 'warning' ? 'ring-1 ring-orange-400 ring-offset-1' : ''}`}>
            <CardHeader>
              <CardTitle className="flex items-center justify-between">
                <span className="flex items-center gap-2">
                  <Building2 className="h-5 w-5" />
                  {tenant.name}
                </span>
                <div className="flex items-center gap-2">
                  {health && (
                    <Badge className={
                      health.status === 'critical' ? 'bg-red-100 text-red-800 dark:bg-red-900 dark:text-red-200' :
                      health.status === 'warning' ? 'bg-orange-100 text-orange-800 dark:bg-orange-900 dark:text-orange-200' :
                      'bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-200'
                    }>
                      {health.status}
                    </Badge>
                  )}
                </div>
              </CardTitle>
              <CardDescription className="flex items-center gap-2">
                <Mail className="h-4 w-4" />
                {tenant.contactEmail}
              </CardDescription>
              {health && (
                <div className="flex gap-3 text-xs text-muted-foreground mt-1">
                  <span className="flex items-center gap-1">
                    <span className={`inline-block w-2 h-2 rounded-full ${health.criticalOffenses > 0 ? 'bg-red-500' : 'bg-muted-foreground/40'}`} />
                    {health.criticalOffenses} critical
                  </span>
                  <span className="flex items-center gap-1">
                    <span className="inline-block w-2 h-2 rounded-full bg-orange-400" />
                    {health.openOffenses} open
                  </span>
                  <span className="flex items-center gap-1">
                    <span className="inline-block w-2 h-2 rounded-full bg-blue-400" />
                    {health.activeUsers} users
                  </span>
                </div>
              )}
            </CardHeader>
            
            <CardContent className="space-y-4">
              {/* Ingest/forwarder configuration (BindPlane, Fluent Bit, OTLP)
                  lives on Log Sources → Forwarders now. */}
              <div className="flex items-center justify-between text-sm pb-1">
                <span className="text-muted-foreground flex items-center gap-2">
                  <Database className="h-4 w-4" />
                  Ingest &amp; forwarders
                </span>
                <Button asChild size="sm" variant="ghost" className="text-xs h-7 text-cyan-400">
                  <Link href="/log-sources">Manage on Log Sources</Link>
                </Button>
              </div>

              <div className="flex items-center justify-between">
                <Label className="text-sm font-medium flex items-center gap-2">
                  <AlertTriangle className="h-4 w-4" />
                  Alert Threshold
                </Label>
                <Select 
                  value={tenant.alertThreshold} 
                  onValueChange={(value) => updateAlertThreshold(tenant.id, value)}
                >
                  <SelectTrigger className="w-32">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="critical">Critical</SelectItem>
                    <SelectItem value="high">High</SelectItem>
                    <SelectItem value="medium">Medium</SelectItem>
                    <SelectItem value="low">Low</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              
              <div className="flex items-center justify-between">
                <Label className="text-sm font-medium flex items-center gap-2">
                  <Mail className="h-4 w-4" />
                  Email Alerts
                </Label>
                <Switch
                  checked={Boolean(tenant.emailEnabled)}
                  onCheckedChange={(checked) => toggleEmailNotifications(tenant.id, checked)}
                  aria-label={`Email alerts for ${tenant.name}`}
                />
              </div>

              <div className="flex items-center justify-between text-sm">
                <span className="text-muted-foreground">API quota</span>
                <span className="font-mono">
                  {(tenant as any).apiQuotaPerMinute === 0
                    ? "unlimited"
                    : `${formatNumber(((tenant as any).apiQuotaPerMinute ?? 1000))}/min`}
                </span>
              </div>
              
              <div className="space-y-2">
                <Label className="text-sm font-medium flex items-center gap-2">
                  <Target className="h-4 w-4" />
                  Auto-Offense Threshold
                </Label>
                <div className="px-3 py-2 border rounded-md">
                  <div className="flex items-center justify-between mb-2">
                    <span className="text-xs text-muted-foreground">Low (1)</span>
                    <span className="text-sm font-semibold text-blue-600 dark:text-blue-400">
                      {(localThresholds[tenant.id] ?? tenant.autoOffenseThreshold ?? 8.0).toFixed(1)}
                    </span>
                    <span className="text-xs text-muted-foreground">High (10)</span>
                  </div>
                  <Slider
                    min={1}
                    max={10}
                    step={0.5}
                    value={[localThresholds[tenant.id] ?? tenant.autoOffenseThreshold ?? 8.0]}
                    onValueChange={(values) => setLocalThresholds(prev => ({ ...prev, [tenant.id]: values[0] }))}
                    onValueCommit={(values) => {
                      updateOffenseThreshold(tenant.id, values[0]);
                      setLocalThresholds(prev => {
                        const next = { ...prev };
                        delete next[tenant.id];
                        return next;
                      });
                    }}
                    className="w-full"
                    data-testid={`slider-offense-threshold-${tenant.id}`}
                  />
                  <p className="text-xs text-muted-foreground mt-1">
                    Automatically create offenses for threats ≥ {(localThresholds[tenant.id] ?? tenant.autoOffenseThreshold ?? 8.0).toFixed(1)}
                  </p>
                </div>
              </div>
              
              <TenantRetentionSection tenant={tenant} tenantPolicy={effectivePolicies[tenant.id] ?? null} />

              <div className="pt-3 border-t">
                <div className="flex items-center justify-between text-sm">
                  <span className="text-muted-foreground">Severity Level</span>
                  <Badge className={getSeverityColor(tenant.alertThreshold)}>
                    {(tenant.alertThreshold || 'medium').toUpperCase()}
                  </Badge>
                </div>
                <div className="flex items-center justify-between text-sm mt-2">
                  <span className="text-muted-foreground">Created</span>
                  <span className="text-foreground">
                    {formatDate(tenant.createdAt)}
                  </span>
                </div>
              </div>
            </CardContent>
          </Card>
            );
          })}
        </div>

        {filteredTenants.length > visibleTenants.length && (
          <div className="flex justify-center">
            <Button
              variant="outline"
              onClick={() => setTenantsShown((n) => n + TENANTS_PAGE)}
              data-testid="button-show-more-tenants"
            >
              Show more ({filteredTenants.length - visibleTenants.length} remaining)
            </Button>
          </div>
        )}

        {tenants?.length !== 0 && filteredTenants.length === 0 && (
          <Card className="text-center py-8">
            <CardContent className="pt-6">
              <p className="text-muted-foreground">No tenant matches “{tenantSearch}”.</p>
            </CardContent>
          </Card>
        )}

        {tenants?.length === 0 && (
          <Card className="text-center py-12">
            <CardContent>
              <Building2 className="h-12 w-12 mx-auto text-muted-foreground mb-4" />
              <h3 className="text-lg font-medium text-foreground mb-2">
                No tenants configured
              </h3>
              <p className="text-muted-foreground mb-4">
                Add your first organization to start monitoring security logs
              </p>
              <Button onClick={() => setOpen(true)}>
                <Users className="h-4 w-4 mr-2" />
                Add First Tenant
              </Button>
            </CardContent>
          </Card>
        )}
      </PageContainer>
    </div>
    </RoleGuard>
  );
}