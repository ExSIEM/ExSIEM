import { Switch, Route, useLocation } from "wouter";
import { Suspense, lazy, useEffect, useState } from "react";
import { queryClient } from "./lib/queryClient";
import { QueryClientProvider, useQuery } from "@tanstack/react-query";
import { Toaster } from "@/components/ui/toaster";
import { TooltipProvider } from "@/components/ui/tooltip";
import { useAuth } from "@/hooks/useAuth";
import { WebSocketProvider } from "@/hooks/use-websocket";
import { EulaModal, EULA_VERSION } from "@/components/EulaModal";
import { ErrorBoundary } from "@/components/ErrorBoundary";

// Critical-path pages — kept static (needed before auth resolves)
import NotFound from "@/pages/not-found";
import LoginPage from "@/pages/login";
import Home from "@/pages/home";
import AppShell from "@/components/AppShell";
import LicensePage from "@/pages/license";

// All other pages are lazy-loaded — downloaded only when navigated to
const UnifiedDashboard    = lazy(() => import("@/pages/unified-dashboard"));
const Tenants             = lazy(() => import("@/pages/tenants"));
const AiModels            = lazy(() => import("@/pages/ai-models"));
const AiTaskAssignments   = lazy(() => import("@/pages/ai-task-assignments"));
const LogSearch           = lazy(() => import("@/pages/log-search"));
const LiveLogs            = lazy(() => import("@/pages/live-logs"));
const ExQLExplorer        = lazy(() => import("@/pages/exql-explorer"));
const ThreatIntelHub      = lazy(() => import("@/pages/threat-intel"));
const SavedSearchesPage   = lazy(() => import("@/pages/saved-searches"));
const LogManagement       = lazy(() => import("@/pages/log-management"));
const Users               = lazy(() => import("@/pages/users"));
const Assets              = lazy(() => import("@/pages/assets"));
const Agents              = lazy(() => import("@/pages/agents"));
const Roles               = lazy(() => import("@/pages/roles"));
const Notifications       = lazy(() => import("@/pages/notifications"));
const NetworkHierarchy    = lazy(() => import("@/pages/network-hierarchy"));
const MFASetup            = lazy(() => import("@/pages/mfa-setup"));
const Offenses            = lazy(() => import("@/pages/offenses"));
const OffenseDetail       = lazy(() => import("@/pages/offense-detail"));
const Artifacts           = lazy(() => import("@/pages/artifacts"));
const IOCManagement       = lazy(() => import("@/pages/ioc-management"));
const IocEnrichment       = lazy(() => import("@/pages/ioc-enrichment"));
const OnboardingWizard    = lazy(() => import("@/pages/onboarding"));
const AIAnalyst           = lazy(() => import("@/pages/ai-analyst"));
const AiHarness           = lazy(() => import("@/pages/ai-harness"));
const APIDocumentation    = lazy(() => import("@/pages/api-documentation"));
const StorageSettings     = lazy(() => import("@/pages/storage-settings"));
const RetentionSettings   = lazy(() => import("@/pages/retention-settings"));
const SIEMAlerts          = lazy(() => import("@/pages/siem-alerts"));
const CorrelationRules    = lazy(() => import("@/pages/correlation-rules"));
const DetectionRules      = lazy(() => import("@/pages/detection-rules"));
const DataFields          = lazy(() => import("@/pages/data-fields"));
const LogSources          = lazy(() => import("@/pages/log-sources"));
const Integrations        = lazy(() => import("@/pages/integrations"));
const Compliance          = lazy(() => import("@/pages/compliance"));
const SLAConfig           = lazy(() => import("@/pages/sla-config"));
const SoarPlaybooks       = lazy(() => import("@/pages/soar-playbooks"));
const AttackPath          = lazy(() => import("@/pages/attack-path"));
const DarkWebMonitoring   = lazy(() => import("@/pages/dark-web-monitoring"));
const Ueba                = lazy(() => import("@/pages/ueba"));
const BillingDashboard    = lazy(() => import("@/pages/billing-dashboard"));
const Observability       = lazy(() => import("@/pages/observability"));
const SecurityAuditLogs   = lazy(() => import("@/pages/security-audit-logs"));
const SecurityDashboard   = lazy(() => import("@/pages/security-dashboard"));
const ApiKeys             = lazy(() => import("./pages/api-keys"));
const IpAccessRules       = lazy(() => import("./pages/ip-access-rules"));
const BackupDashboard     = lazy(() => import("./pages/backup-dashboard"));
const EntityProfiling     = lazy(() => import("./pages/entity-profiling"));
const Cases               = lazy(() => import("@/pages/cases"));
const CaseDetail          = lazy(() => import("@/pages/case-detail"));
const NetworkFlow         = lazy(() => import("@/pages/network-flow"));
const NetworkBaseline     = lazy(() => import("@/pages/network-baseline"));
const Deception           = lazy(() => import("@/pages/deception"));
const FederatedSearch     = lazy(() => import("@/pages/federated-search"));
const MobileDashboard     = lazy(() => import("@/pages/mobile-dashboard"));
const MobileInstall       = lazy(() => import("@/pages/mobile-install"));
const AttackChains        = lazy(() => import("@/pages/attack-chains"));
const ThreatHunting       = lazy(() => import("@/pages/threat-hunting"));
const BreachCalculator    = lazy(() => import("@/pages/breach-calculator"));
const SOCMetrics          = lazy(() => import("@/pages/soc-metrics"));
const CommunityIntel      = lazy(() => import("@/pages/community-intel"));
const MitreCoverage       = lazy(() => import("@/pages/mitre-coverage"));
const ExecutiveDashboard  = lazy(() => import("@/pages/executive-dashboard"));
const SupplyChain         = lazy(() => import("@/pages/supply-chain"));
const ZeroTrust           = lazy(() => import("@/pages/zero-trust"));
const ClusterManagement   = lazy(() => import("@/pages/cluster-management"));
const FleetDashboard      = lazy(() => import("@/pages/fleet-dashboard"));
const UpdateCenter        = lazy(() => import("@/pages/update-center"));
const SupportPage         = lazy(() => import("@/pages/support"));
const PurpleTeam          = lazy(() => import("@/pages/purple-team"));
const SocCommandCenter    = lazy(() => import("@/pages/soc-command-center"));
const Dashboard           = lazy(() => import("@/pages/dashboard"));
const OperationsDashboard = lazy(() => import("@/pages/operations-dashboard"));
const RoiDashboard        = lazy(() => import("@/pages/roi-dashboard"));
const SocDashboard        = lazy(() => import("@/pages/soc-dashboard"));
const SigmaRules          = lazy(() => import("@/pages/sigma-rules"));
const SuppressionRules    = lazy(() => import("@/pages/suppression-rules"));
const SsoConfig           = lazy(() => import("@/pages/sso-config"));
const ScheduledReports    = lazy(() => import("@/pages/scheduled-reports"));
const CustomDashboards    = lazy(() => import("@/pages/custom-dashboards"));
const DataExport          = lazy(() => import("@/pages/data-export"));
const EdrIntegrations     = lazy(() => import("@/pages/edr-integrations"));
const BrandingPage        = lazy(() => import("@/pages/branding"));
const HuntWorkbench       = lazy(() => import("@/pages/hunt-workbench"));

function PageLoader() {
  return (
    <div className="flex items-center justify-center min-h-screen bg-[#060e1a]">
      <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-cyan-400" />
    </div>
  );
}

// Redirect component for /soc route to maintain backward compatibility
function SocRedirect() {
  const [, setLocation] = useLocation();

  useEffect(() => {
    setLocation('/soc-view');
  }, [setLocation]);

  return (
    <div className="flex items-center justify-center min-h-screen bg-black text-white" data-testid="soc-redirect-loading">
      <div className="text-center">
        <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-cyan-400 mx-auto mb-4"></div>
        <p className="text-gray-400">Redirecting to SOC Dashboard...</p>
      </div>
    </div>
  );
}

function Router() {
  const { isAuthenticated, isLoading, user } = useAuth();
  const [routerLocation] = useLocation();
  const userData = user as { id?: string; tenantId?: string; eulaAcceptedAt?: string | null; eulaVersion?: string | null } | undefined;
  const [eulaAccepted, setEulaAccepted] = useState<boolean | null>(null);

  const { data: licenseStatus, isLoading: licenseLoading } = useQuery<{
    valid: boolean;
    type: string;
  }>({
    queryKey: ["/api/license/status"],
    enabled: isAuthenticated,
    staleTime: 5 * 60 * 1000,
    retry: false,
  });

  // Determine EULA state once user data resolves. Re-prompt when the accepted
  // version differs from the current one (the terms changed materially).
  useEffect(() => {
    if (userData !== undefined) {
      const accepted = !!userData?.eulaAcceptedAt && userData?.eulaVersion === EULA_VERSION;
      setEulaAccepted(accepted);
    }
  }, [userData]);

  if (isLoading || (isAuthenticated && licenseLoading)) {
    return (
      <div className="flex items-center justify-center min-h-screen bg-gray-50 dark:bg-gray-900" data-testid="auth-loading">
        <div className="text-center">
          <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-primary mx-auto mb-4"></div>
          <p className="text-gray-500 dark:text-gray-400">Loading...</p>
        </div>
      </div>
    );
  }

  if (!isAuthenticated) {
    return (
      <Switch>
        <Route path="/" component={LoginPage} />
        <Route component={LoginPage} />
      </Switch>
    );
  }

  // ExSIEM is GPLv2 free software (see LICENSING.md) — core features are never
  // gated behind a license key. A key only carries optional ExSIEM Cloud /
  // Support entitlements, which users can add later via the /license page; it
  // is never required to use the product. So there is no license wall here.

  // Show the first-use notice (GPLv2 + no-warranty) once per current version,
  // independent of license state — a free product must still surface its terms.
  const showEula = isAuthenticated && eulaAccepted === false;

  return (
    <>
    {showEula && (
      <EulaModal
        open={showEula}
        onAccepted={() => setEulaAccepted(true)}
      />
    )}
    <WebSocketProvider userId={userData?.id} tenantId={userData?.tenantId || userData?.id}>
    <AppShell>
    <ErrorBoundary resetKey={routerLocation}>
    <Suspense fallback={<PageLoader />}>
    <Switch>
      <Route path="/" component={Home} />
      <Route path="/dashboard" component={Dashboard} />
      <Route path="/security" component={UnifiedDashboard} />
      <Route path="/tenants" component={Tenants} />
      <Route path="/ai-models" component={AiModels} />
      <Route path="/ai-task-assignments" component={AiTaskAssignments} />
      <Route path="/observability" component={Observability} />
      <Route path="/security-dashboard" component={SecurityDashboard} />
      <Route path="/log-search" component={LogSearch} />
      <Route path="/live-logs" component={LiveLogs} />
      <Route path="/exql" component={ExQLExplorer} />
      <Route path="/exql-explorer" component={ExQLExplorer} />
      <Route path="/saved-searches" component={SavedSearchesPage} />
      <Route path="/threat-intel" component={ThreatIntelHub} />
      <Route path="/log-management" component={LogManagement} />
      <Route path="/users" component={Users} />
      <Route path="/assets" component={Assets} />
      <Route path="/agents" component={Agents} />
      <Route path="/roles" component={Roles} />
      <Route path="/notifications" component={Notifications} />
      <Route path="/network-hierarchy" component={NetworkHierarchy} />
      <Route path="/mfa-setup" component={MFASetup} />
      <Route path="/offenses" component={Offenses} />
      <Route path="/offenses/:id" component={OffenseDetail} />
      <Route path="/artifacts" component={Artifacts} />
      <Route path="/ioc-management" component={IOCManagement} />
      <Route path="/ioc-enrichment" component={IocEnrichment} />
      <Route path="/onboarding" component={OnboardingWizard} />
      <Route path="/ai-analyst" component={AIAnalyst} />
      <Route path="/ai-harness" component={AiHarness} />
      <Route path="/api-documentation" component={APIDocumentation} />
      <Route path="/storage-settings" component={StorageSettings} />
      <Route path="/retention-settings" component={RetentionSettings} />
      <Route path="/siem-alerts" component={SIEMAlerts} />
      <Route path="/correlation-rules" component={CorrelationRules} />
      <Route path="/detection-rules" component={DetectionRules} />
      <Route path="/data-fields" component={DataFields} />
      <Route path="/log-sources" component={LogSources} />
      <Route path="/integrations" component={Integrations} />
      <Route path="/compliance" component={Compliance} />
      <Route path="/sla-config" component={SLAConfig} />
      <Route path="/operations" component={OperationsDashboard} />
      <Route path="/soar-playbooks" component={SoarPlaybooks} />
      <Route path="/attack-path" component={AttackPath} />
      <Route path="/roi-dashboard" component={RoiDashboard} />
      <Route path="/dark-web-monitoring" component={DarkWebMonitoring} />
      <Route path="/ueba" component={Ueba} />
      <Route path="/billing" component={BillingDashboard} />
      <Route path="/billing-dashboard" component={BillingDashboard} />
      <Route path="/security-audit-logs" component={SecurityAuditLogs} />
      <Route path="/api-keys" component={ApiKeys} />
      <Route path="/ip-access-rules" component={IpAccessRules} />
      <Route path="/backup-dashboard" component={BackupDashboard} />
      <Route path="/entity-profiling" component={EntityProfiling} />
      <Route path="/soc-view" component={SocDashboard} />
      <Route path="/soc-dashboard" component={SocDashboard} />
      <Route path="/soc" component={SocRedirect} />
      <Route path="/cases" component={Cases} />
      <Route path="/cases/:id" component={CaseDetail} />
      <Route path="/network-flow" component={NetworkFlow} />
      <Route path="/network-baseline" component={NetworkBaseline} />
      <Route path="/deception" component={Deception} />
      <Route path="/federated-search" component={FederatedSearch} />
      <Route path="/support" component={SupportPage} />
      <Route path="/mobile" component={MobileDashboard} />
      <Route path="/mobile-install" component={MobileInstall} />
      <Route path="/soc-command-center" component={SocCommandCenter} />
      <Route path="/attack-chains" component={AttackChains} />
      <Route path="/purple-team" component={PurpleTeam} />
      <Route path="/threat-hunting" component={ThreatHunting} />
      <Route path="/hunt-workbench" component={HuntWorkbench} />
      <Route path="/breach-calculator" component={BreachCalculator} />
      <Route path="/soc-metrics" component={SOCMetrics} />
      <Route path="/community-intel" component={CommunityIntel} />
      <Route path="/mitre-coverage" component={MitreCoverage} />
      <Route path="/mitre-attack" component={MitreCoverage} />
      <Route path="/settings" component={Integrations} />
      <Route path="/reports" component={Compliance} />
      <Route path="/playbooks" component={SoarPlaybooks} />
      <Route path="/audit-logs" component={SecurityAuditLogs} />
      <Route path="/security-audit" component={SecurityAuditLogs} />
      <Route path="/dark-web-monitor" component={DarkWebMonitoring} />
      <Route path="/operations-dashboard" component={OperationsDashboard} />
      <Route path="/executive-dashboard" component={ExecutiveDashboard} />
      <Route path="/supply-chain" component={SupplyChain} />
      <Route path="/zero-trust" component={ZeroTrust} />
      <Route path="/cluster-management" component={ClusterManagement} />
      <Route path="/fleet-dashboard" component={FleetDashboard} />
      <Route path="/sigma-rules" component={SigmaRules} />
      <Route path="/suppression-rules" component={SuppressionRules} />
      <Route path="/sso-config" component={SsoConfig} />
      <Route path="/scheduled-reports" component={ScheduledReports} />
      <Route path="/custom-dashboards/:id" component={CustomDashboards} />
      <Route path="/custom-dashboards" component={CustomDashboards} />
      <Route path="/data-export" component={DataExport} />
      <Route path="/edr-integrations" component={EdrIntegrations} />
      <Route path="/branding" component={BrandingPage} />
      <Route path="/about" component={UpdateCenter} />
      <Route path="/update-center" component={UpdateCenter} />
      <Route path="/license" component={LicensePage} />
      <Route component={NotFound} />
    </Switch>
    </Suspense>
    </ErrorBoundary>
    </AppShell>
    </WebSocketProvider>
    </>
  );
}

function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <TooltipProvider>
        <Toaster />
        <Router />
      </TooltipProvider>
    </QueryClientProvider>
  );
}

export default App;
