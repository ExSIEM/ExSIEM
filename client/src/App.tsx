import { Switch, Route, useLocation } from "wouter";
import { Suspense, useEffect, useState, type ReactNode } from "react";
import { lazyWithReload } from "@/lib/lazyWithReload";
import { queryClient } from "./lib/queryClient";
import { QueryClientProvider, useQuery } from "@tanstack/react-query";
import { Toaster } from "@/components/ui/toaster";
import { TooltipProvider } from "@/components/ui/tooltip";
import { useAuth } from "@/hooks/useAuth";
import { useClockPreference } from "@/hooks/useClockPreference";
import { WebSocketProvider } from "@/hooks/use-websocket";
import { EulaModal, EULA_VERSION } from "@/components/EulaModal";
import { ErrorBoundary } from "@/components/ErrorBoundary";

// Critical-path pages — kept static (needed before auth resolves)
import NotFound from "@/pages/not-found";
import LoginPage from "@/pages/login";
import Home from "@/pages/home";
import AppShell from "@/components/AppShell";
import { isPhoneRoute, isPhoneWidth, isStandaloneDisplay, shouldOpenPhoneDashboard } from "@/lib/phoneShell";
import LicensePage from "@/pages/license";
import DetectionContentPage from "@/pages/detection-content";

// All other pages are lazy-loaded — downloaded only when navigated to
const Tenants             = lazyWithReload(() => import("@/pages/tenants"));
const TenantOverview      = lazyWithReload(() => import("@/pages/tenant-overview"));
const AiModels            = lazyWithReload(() => import("@/pages/ai-models"));
const AiTaskAssignments   = lazyWithReload(() => import("@/pages/ai-task-assignments"));
const SystemHealth        = lazyWithReload(() => import("@/pages/system-health"));
const LogSearch           = lazyWithReload(() => import("@/pages/log-search"));
const LiveLogs            = lazyWithReload(() => import("@/pages/live-logs"));
const ExQLExplorer        = lazyWithReload(() => import("@/pages/exql-explorer"));
const ThreatIntelHub      = lazyWithReload(() => import("@/pages/threat-intel"));
const SavedSearchesPage   = lazyWithReload(() => import("@/pages/saved-searches"));
const LogManagement       = lazyWithReload(() => import("@/pages/log-management"));
const Users               = lazyWithReload(() => import("@/pages/users"));
const Assets              = lazyWithReload(() => import("@/pages/assets"));
const Vulnerabilities     = lazyWithReload(() => import("@/pages/vulnerabilities"));
const Agents              = lazyWithReload(() => import("@/pages/agents"));
const AgentGroups         = lazyWithReload(() => import("@/pages/agent-groups"));
const FleetQuery          = lazyWithReload(() => import("@/pages/fleet-query"));
const FleetHealth         = lazyWithReload(() => import("@/pages/fleet-health"));
const Roles               = lazyWithReload(() => import("@/pages/roles"));
const Notifications       = lazyWithReload(() => import("@/pages/notifications"));
const NetworkHierarchy    = lazyWithReload(() => import("@/pages/network-hierarchy"));
const MFASetup            = lazyWithReload(() => import("@/pages/mfa-setup"));
const MFAStepUp           = lazyWithReload(() => import("@/pages/mfa-step-up"));
const Offenses            = lazyWithReload(() => import("@/pages/offenses"));
const OffenseDetail       = lazyWithReload(() => import("@/pages/offense-detail"));
const Artifacts           = lazyWithReload(() => import("@/pages/artifacts"));
const IOCManagement       = lazyWithReload(() => import("@/pages/ioc-management"));
const ThreatRules         = lazyWithReload(() => import("@/pages/threat-rules"));
const AgentDetectionRules = lazyWithReload(() => import("@/pages/agent-detection-rules"));
const LogPipelineRules    = lazyWithReload(() => import("@/pages/log-pipeline-rules"));
const IocEnrichment       = lazyWithReload(() => import("@/pages/ioc-enrichment"));
const OnboardingWizard    = lazyWithReload(() => import("@/pages/onboarding"));
const AIAnalyst           = lazyWithReload(() => import("@/pages/ai-analyst"));
const AiHarness           = lazyWithReload(() => import("@/pages/ai-harness"));
const APIDocumentation    = lazyWithReload(() => import("@/pages/api-documentation"));
const StorageSettings     = lazyWithReload(() => import("@/pages/storage-settings"));
const RetentionSettings   = lazyWithReload(() => import("@/pages/retention-settings"));
const SIEMAlerts          = lazyWithReload(() => import("@/pages/siem-alerts"));
const CorrelationRules    = lazyWithReload(() => import("@/pages/correlation-rules"));
const ReferenceSets       = lazyWithReload(() => import("@/pages/reference-sets"));
const DetectionRules      = lazyWithReload(() => import("@/pages/detection-rules"));
const DataFields          = lazyWithReload(() => import("@/pages/data-fields"));
const LogSources          = lazyWithReload(() => import("@/pages/log-sources"));
const Integrations        = lazyWithReload(() => import("@/pages/integrations"));
const Compliance          = lazyWithReload(() => import("@/pages/compliance"));
const SLAConfig           = lazyWithReload(() => import("@/pages/sla-config"));
const SoarPlaybooks       = lazyWithReload(() => import("@/pages/soar-playbooks"));
const ResponseCenter      = lazyWithReload(() => import("@/pages/response-center"));
const ResponseRun         = lazyWithReload(() => import("@/pages/response-run"));
const AttackPath          = lazyWithReload(() => import("@/pages/attack-path"));
const DarkWebMonitoring   = lazyWithReload(() => import("@/pages/dark-web-monitoring"));
const Ueba                = lazyWithReload(() => import("@/pages/ueba"));
const BillingDashboard    = lazyWithReload(() => import("@/pages/billing-dashboard"));
const Observability       = lazyWithReload(() => import("@/pages/observability"));
const SecurityAuditLogs   = lazyWithReload(() => import("@/pages/security-audit-logs"));
const SecurityDashboard   = lazyWithReload(() => import("@/pages/security-dashboard"));
const ApiKeys             = lazyWithReload(() => import("./pages/api-keys"));
const IpAccessRules       = lazyWithReload(() => import("./pages/ip-access-rules"));
const BackupDashboard     = lazyWithReload(() => import("./pages/backup-dashboard"));
const EntityProfiling     = lazyWithReload(() => import("./pages/entity-profiling"));
const Cases               = lazyWithReload(() => import("@/pages/cases"));
const CaseDetail          = lazyWithReload(() => import("@/pages/case-detail"));
const NetworkFlow         = lazyWithReload(() => import("@/pages/network-flow"));
const NetworkBaseline     = lazyWithReload(() => import("@/pages/network-baseline"));
const Deception           = lazyWithReload(() => import("@/pages/deception"));
const FederatedSearch     = lazyWithReload(() => import("@/pages/federated-search"));
const MobileDashboard     = lazyWithReload(() => import("@/pages/mobile-dashboard"));
const MobileInstall       = lazyWithReload(() => import("@/pages/mobile-install"));
const MobileApp           = lazyWithReload(() => import("@/pages/mobile-app"));
const AttackChains        = lazyWithReload(() => import("@/pages/attack-chains"));
const ThreatHunting       = lazyWithReload(() => import("@/pages/threat-hunting"));
const BreachCalculator    = lazyWithReload(() => import("@/pages/breach-calculator"));
const SOCMetrics          = lazyWithReload(() => import("@/pages/soc-metrics"));
const CommunityIntel      = lazyWithReload(() => import("@/pages/community-intel"));
const MitreCoverage       = lazyWithReload(() => import("@/pages/mitre-coverage"));
const AgentIdentity       = lazyWithReload(() => import("@/pages/agent-identity"));
const ExecutiveDashboard  = lazyWithReload(() => import("@/pages/executive-dashboard"));
const SupplyChain         = lazyWithReload(() => import("@/pages/supply-chain"));
const ZeroTrust           = lazyWithReload(() => import("@/pages/zero-trust"));
const ClusterManagement   = lazyWithReload(() => import("@/pages/cluster-management"));
const FleetDashboard      = lazyWithReload(() => import("@/pages/fleet-dashboard"));
const AgentHub            = lazyWithReload(() => import("@/pages/agent-hub"));
const VulnerabilityOverview = lazyWithReload(() => import("@/pages/vulnerability-overview"));
const UpdateCenter        = lazyWithReload(() => import("@/pages/update-center"));
const SupportPage         = lazyWithReload(() => import("@/pages/support"));
const PurpleTeam          = lazyWithReload(() => import("@/pages/purple-team"));
const SocCommandCenter    = lazyWithReload(() => import("@/pages/soc-command-center"));
const Dashboard           = lazyWithReload(() => import("@/pages/dashboard"));
const OperationsDashboard = lazyWithReload(() => import("@/pages/operations-dashboard"));
const RoiDashboard        = lazyWithReload(() => import("@/pages/roi-dashboard"));
const SigmaRules          = lazyWithReload(() => import("@/pages/sigma-rules"));
const SuppressionRules    = lazyWithReload(() => import("@/pages/suppression-rules"));
const SsoConfig           = lazyWithReload(() => import("@/pages/sso-config"));
const ScheduledReports    = lazyWithReload(() => import("@/pages/scheduled-reports"));
const CustomDashboards    = lazyWithReload(() => import("@/pages/custom-dashboards"));
const DataExport          = lazyWithReload(() => import("@/pages/data-export"));
const EdrIntegrations     = lazyWithReload(() => import("@/pages/edr-integrations"));
const FileWatchSources    = lazyWithReload(() => import("@/pages/file-watch-sources"));
const BrandingPage        = lazyWithReload(() => import("@/pages/branding"));
const HuntWorkbench       = lazyWithReload(() => import("@/pages/hunt-workbench"));

function PageLoader() {
  return (
    <div className="flex items-center justify-center min-h-screen bg-[#060e1a]">
      <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-cyan-400" />
    </div>
  );
}

/**
 * The frame for the phone app's own screens (/mobile, /mobile-app,
 * /mobile-install). They carry their own header and bottom nav; inside the
 * desktop AppShell an iPhone gave the phone dashboard 166 of 390 pixels
 * beside a 224-pixel sidebar (client/src/lib/phoneShell.ts).
 */
function PhoneFrame({ children }: { children: ReactNode }) {
  return <main className="min-h-[100dvh] bg-[#0f172a]">{children}</main>;
}

function Router() {
  const { isAuthenticated, isLoading, user } = useAuth();
  // The clock preference (local/UTC, 12h/24h) is read here so a change re-renders
  // every mounted page: plain formatDateTime() calls in page bodies pick it up on
  // that render. Memoised components subscribe themselves (see the hook).
  useClockPreference();
  const [routerLocation, navigate] = useLocation();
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

  // The installed app launches at the manifest's start_url, "/", the desktop
  // home. On a phone the app's home is the phone dashboard, where "Enable
  // Offense Alerts" lives — so the home-screen icon opens it there, and so
  // does signing in inside the installed app (login lands on "/"). Desktop
  // installs and every browser tab keep "/".
  useEffect(() => {
    if (!isAuthenticated) return;
    if (shouldOpenPhoneDashboard({ path: routerLocation, standalone: isStandaloneDisplay(), narrow: isPhoneWidth() })) {
      navigate("/mobile", { replace: true });
    }
  }, [isAuthenticated, routerLocation, navigate]);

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
  // gated behind a license key. The only key ExSIEM issues is an optional,
  // short-lived support-access grant, which users may add later via the /license
  // page; it is never required to use the product. So there is no license wall.

  // Show the first-use notice (GPLv2 + no-warranty) once per current version,
  // independent of license state — a free product must still surface its terms.
  const showEula = isAuthenticated && eulaAccepted === false;
  const Frame = isPhoneRoute(routerLocation) ? PhoneFrame : AppShell;

  return (
    <>
    {showEula && (
      <EulaModal
        open={showEula}
        onAccepted={() => setEulaAccepted(true)}
      />
    )}
    <WebSocketProvider userId={userData?.id} tenantId={userData?.tenantId || userData?.id}>
    <Frame>
    <ErrorBoundary resetKey={routerLocation}>
    <Suspense fallback={<PageLoader />}>
    <Switch>
      <Route path="/" component={Home} />
      <Route path="/dashboard" component={Dashboard} />
      <Route path="/tenants" component={Tenants} />
      <Route path="/tenants/overview" component={TenantOverview} />
      <Route path="/ai-models" component={AiModels} />
      <Route path="/ai-task-assignments" component={AiTaskAssignments} />
      <Route path="/system-health" component={SystemHealth} />
      <Route path="/observability" component={Observability} />
      <Route path="/security-dashboard" component={SecurityDashboard} />
      <Route path="/log-search" component={LogSearch} />
      <Route path="/live-logs" component={LiveLogs} />
      <Route path="/exql" component={ExQLExplorer} />
      <Route path="/saved-searches" component={SavedSearchesPage} />
      <Route path="/threat-intel" component={ThreatIntelHub} />
      <Route path="/log-management" component={LogManagement} />
      <Route path="/users" component={Users} />
      <Route path="/assets" component={Assets} />
      <Route path="/vulnerabilities" component={Vulnerabilities} />
      <Route path="/agents" component={Agents} />
      <Route path="/agent-groups" component={AgentGroups} />
      <Route path="/fleet-query" component={FleetQuery} />
      <Route path="/fleet-health" component={FleetHealth} />
      <Route path="/roles" component={Roles} />
      <Route path="/notifications" component={Notifications} />
      <Route path="/network-hierarchy" component={NetworkHierarchy} />
      <Route path="/mfa-setup" component={MFASetup} />
      {/* Same root as /mfa-setup on purpose: SPA roots are reserved against honeypot paths by first segment. */}
      <Route path="/mfa-setup/step-up" component={MFAStepUp} />
      <Route path="/offenses" component={Offenses} />
      {/* Keyed by the record id. wouter re-renders the SAME element for
          /offenses/A → /offenses/B (and /cases/A → /cases/B below), so without
          the key every useState on the page survives the switch: the case
          page's Resolve dialog carried A's disposition and notes onto B after
          `t` (take next), and so did the comment draft and the info-request
          form. A new key is a new page. */}
      <Route path="/offenses/:id">{(params) => <OffenseDetail key={params.id} />}</Route>
      <Route path="/artifacts" component={Artifacts} />
      <Route path="/ioc-management" component={IOCManagement} />
      <Route path="/threat-rules" component={ThreatRules} />
      <Route path="/agent-detection-rules" component={AgentDetectionRules} />
      <Route path="/log-pipeline-rules" component={LogPipelineRules} />
      <Route path="/ioc-enrichment" component={IocEnrichment} />
      <Route path="/onboarding" component={OnboardingWizard} />
      <Route path="/ai-analyst" component={AIAnalyst} />
      <Route path="/ai-harness" component={AiHarness} />
      <Route path="/api-documentation" component={APIDocumentation} />
      <Route path="/storage-settings" component={StorageSettings} />
      <Route path="/retention-settings" component={RetentionSettings} />
      <Route path="/siem-alerts" component={SIEMAlerts} />
      <Route path="/correlation-rules" component={CorrelationRules} />
      <Route path="/reference-sets" component={ReferenceSets} />
      <Route path="/detection-rules" component={DetectionRules} />
      <Route path="/data-fields" component={DataFields} />
      <Route path="/log-sources" component={LogSources} />
      <Route path="/integrations" component={Integrations} />
      <Route path="/compliance" component={Compliance} />
      <Route path="/sla-config" component={SLAConfig} />
      <Route path="/operations" component={OperationsDashboard} />
      <Route path="/soar-playbooks" component={SoarPlaybooks} />
      <Route path="/response" component={ResponseCenter} />
      <Route path="/response/runs/:id">{(params) => <ResponseRun key={params.id} />}</Route>
      <Route path="/attack-path" component={AttackPath} />
      <Route path="/roi-dashboard" component={RoiDashboard} />
      <Route path="/dark-web-monitoring" component={DarkWebMonitoring} />
      <Route path="/ueba" component={Ueba} />
      <Route path="/billing" component={BillingDashboard} />
      <Route path="/security-audit-logs" component={SecurityAuditLogs} />
      <Route path="/api-keys" component={ApiKeys} />
      <Route path="/ip-access-rules" component={IpAccessRules} />
      <Route path="/backup-dashboard" component={BackupDashboard} />
      <Route path="/entity-profiling" component={EntityProfiling} />
      <Route path="/cases" component={Cases} />
      <Route path="/cases/:id">{(params) => <CaseDetail key={params.id} />}</Route>
      <Route path="/network-flow" component={NetworkFlow} />
      <Route path="/network-baseline" component={NetworkBaseline} />
      <Route path="/deception" component={Deception} />
      <Route path="/federated-search" component={FederatedSearch} />
      <Route path="/support" component={SupportPage} />
      <Route path="/mobile" component={MobileDashboard} />
      <Route path="/mobile-install" component={MobileInstall} />
      <Route path="/mobile-app" component={MobileApp} />
      <Route path="/soc-command-center" component={SocCommandCenter} />
      <Route path="/attack-chains" component={AttackChains} />
      <Route path="/purple-team" component={PurpleTeam} />
      <Route path="/threat-hunting" component={ThreatHunting} />
      <Route path="/hunt-workbench" component={HuntWorkbench} />
      <Route path="/breach-calculator" component={BreachCalculator} />
      <Route path="/soc-metrics" component={SOCMetrics} />
      <Route path="/community-intel" component={CommunityIntel} />
      <Route path="/mitre-coverage" component={MitreCoverage} />
      <Route path="/agent-identity" component={AgentIdentity} />
      <Route path="/executive-dashboard" component={ExecutiveDashboard} />
      <Route path="/supply-chain" component={SupplyChain} />
      <Route path="/zero-trust" component={ZeroTrust} />
      <Route path="/cluster-management" component={ClusterManagement} />
      <Route path="/fleet-dashboard" component={FleetDashboard} />
      <Route path="/agent-hub" component={AgentHub} />
      <Route path="/vulnerability-overview" component={VulnerabilityOverview} />
      <Route path="/sigma-rules" component={SigmaRules} />
      <Route path="/suppression-rules" component={SuppressionRules} />
      <Route path="/sso-config" component={SsoConfig} />
      <Route path="/scheduled-reports" component={ScheduledReports} />
      <Route path="/custom-dashboards/:id" component={CustomDashboards} />
      <Route path="/custom-dashboards" component={CustomDashboards} />
      {/* The Dashboard Hub landing zone — same page, memorable address. */}
      <Route path="/dashboards" component={CustomDashboards} />
      <Route path="/data-export" component={DataExport} />
      <Route path="/edr-integrations" component={EdrIntegrations} />
      <Route path="/file-watch-sources" component={FileWatchSources} />
      <Route path="/branding" component={BrandingPage} />
      <Route path="/update-center" component={UpdateCenter} />
      <Route path="/license" component={LicensePage} />
      <Route path="/detection-content" component={DetectionContentPage} />
      <Route component={NotFound} />
    </Switch>
    </Suspense>
    </ErrorBoundary>
    </Frame>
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
