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
import { isPhoneRoute, isPhoneBrowser, isStandaloneDisplay, shouldOpenPhoneDashboard } from "@/lib/phoneShell";

// All other pages are lazy-loaded — downloaded only when navigated to
const ExQLExplorer        = lazyWithReload(() => import("@/pages/exql-explorer"));
const LogManagement       = lazyWithReload(() => import("@/pages/log-management"));
const TriageHub           = lazyWithReload(() => import("@/pages/triage-hub"));
const HuntingHub          = lazyWithReload(() => import("@/pages/hunting-hub"));
const DashboardsHub       = lazyWithReload(() => import("@/pages/dashboards-hub"));
const CasesHub            = lazyWithReload(() => import("@/pages/cases-hub"));
const InvestigateHub      = lazyWithReload(() => import("@/pages/investigate-hub"));
const HelpHub             = lazyWithReload(() => import("@/pages/help-hub"));
const MetricsHub          = lazyWithReload(() => import("@/pages/metrics-hub"));
const OperationsHub       = lazyWithReload(() => import("@/pages/operations-hub"));
const VulnerabilitiesHub  = lazyWithReload(() => import("@/pages/vulnerabilities-hub"));
const AssetsHub           = lazyWithReload(() => import("@/pages/assets-hub"));
const RiskHub             = lazyWithReload(() => import("@/pages/risk-hub"));
const IntelHub            = lazyWithReload(() => import("@/pages/intel-hub"));
const AgentsHub           = lazyWithReload(() => import("@/pages/agents-hub"));
const AccessHub           = lazyWithReload(() => import("@/pages/access-hub"));
const TenantsHub          = lazyWithReload(() => import("@/pages/tenants-hub"));
const AiSettingsHub       = lazyWithReload(() => import("@/pages/ai-hub"));
const StorageHub          = lazyWithReload(() => import("@/pages/storage-hub"));
const NotifyHub           = lazyWithReload(() => import("@/pages/notify-hub"));
const SystemHub           = lazyWithReload(() => import("@/pages/system-hub"));
const SearchHub           = lazyWithReload(() => import("@/pages/search-hub"));
const DetectionsHub       = lazyWithReload(() => import("@/pages/detections-hub"));
const Roles               = lazyWithReload(() => import("@/pages/roles"));
const MFASetup            = lazyWithReload(() => import("@/pages/mfa-setup"));
const MFAStepUp           = lazyWithReload(() => import("@/pages/mfa-step-up"));
const OffenseDetail       = lazyWithReload(() => import("@/pages/offense-detail"));
const LogPipelineRules    = lazyWithReload(() => import("@/pages/log-pipeline-rules"));
const OnboardingWizard    = lazyWithReload(() => import("@/pages/onboarding"));
const AIAnalyst           = lazyWithReload(() => import("@/pages/ai-analyst"));
const DataFields          = lazyWithReload(() => import("@/pages/data-fields"));
const LogSources          = lazyWithReload(() => import("@/pages/log-sources"));
const SoarPlaybooks       = lazyWithReload(() => import("@/pages/soar-playbooks"));
const ResponseCenter      = lazyWithReload(() => import("@/pages/response-center"));
const ResponseRun         = lazyWithReload(() => import("@/pages/response-run"));
const CaseDetail          = lazyWithReload(() => import("@/pages/case-detail"));
const Deception           = lazyWithReload(() => import("@/pages/deception"));
const MobileDashboard     = lazyWithReload(() => import("@/pages/mobile-dashboard"));
const MobileInstall       = lazyWithReload(() => import("@/pages/mobile-install"));
const MobileApp           = lazyWithReload(() => import("@/pages/mobile-app"));
const PurpleTeam          = lazyWithReload(() => import("@/pages/purple-team"));
const LogSimulator        = lazyWithReload(() => import("@/pages/log-simulator"));
const EdrIntegrations     = lazyWithReload(() => import("@/pages/edr-integrations"));
const FileWatchSources    = lazyWithReload(() => import("@/pages/file-watch-sources"));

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
  // installs and every browser tab keep "/" — however narrow the desktop
  // window is: it is the phone's browser that decides, not the width.
  useEffect(() => {
    if (!isAuthenticated) return;
    if (shouldOpenPhoneDashboard({ path: routerLocation, standalone: isStandaloneDisplay(), phone: isPhoneBrowser() })) {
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

  // ExSIEM is AGPLv3 free software (see LICENSING.md) — core features are never
  // gated behind a license key. The only key ExSIEM issues is an optional,
  // short-lived support-access grant, which users may add later via the /license
  // page; it is never required to use the product. So there is no license wall.

  // Show the first-use notice (AGPLv3 + no-warranty) once per current version,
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
      <Route path="/dashboard" component={DashboardsHub} />
      <Route path="/tenants" component={TenantsHub} />
      <Route path="/tenants/overview" component={TenantsHub} />
      <Route path="/ai-models" component={AiSettingsHub} />
      <Route path="/ai-task-assignments" component={AiSettingsHub} />
      <Route path="/system-health" component={SystemHub} />
      <Route path="/observability" component={OperationsHub} />
      <Route path="/security-dashboard" component={DashboardsHub} />
      <Route path="/log-search" component={SearchHub} />
      <Route path="/live-logs" component={SearchHub} />
      <Route path="/exql" component={ExQLExplorer} />
      <Route path="/saved-searches" component={SearchHub} />
      <Route path="/threat-intel" component={IntelHub} />
      <Route path="/log-management" component={LogManagement} />
      <Route path="/users" component={Roles} />
      <Route path="/assets" component={AssetsHub} />
      <Route path="/vulnerabilities" component={VulnerabilitiesHub} />
      <Route path="/agents" component={AgentsHub} />
      <Route path="/agent-groups" component={AgentsHub} />
      <Route path="/fleet-query" component={AgentsHub} />
      <Route path="/fleet-health" component={AgentsHub} />
      <Route path="/roles" component={Roles} />
      <Route path="/notifications" component={NotifyHub} />
      <Route path="/network-hierarchy" component={AssetsHub} />
      <Route path="/mfa-setup" component={MFASetup} />
      {/* Same root as /mfa-setup on purpose: SPA roots are reserved against honeypot paths by first segment. */}
      <Route path="/mfa-setup/step-up" component={MFAStepUp} />
      <Route path="/offenses" component={TriageHub} />
      {/* Keyed by the record id. wouter re-renders the SAME element for
          /offenses/A → /offenses/B (and /cases/A → /cases/B below), so without
          the key every useState on the page survives the switch: the case
          page's Resolve dialog carried A's disposition and notes onto B after
          `t` (take next), and so did the comment draft and the info-request
          form. A new key is a new page. */}
      <Route path="/offenses/:id">{(params) => <OffenseDetail key={params.id} />}</Route>
      <Route path="/artifacts" component={CasesHub} />
      <Route path="/ioc-management" component={IntelHub} />
      <Route path="/threat-rules" component={DetectionsHub} />
      <Route path="/agent-detection-rules" component={AgentsHub} />
      <Route path="/log-pipeline-rules" component={LogPipelineRules} />
      <Route path="/ioc-enrichment" component={IntelHub} />
      <Route path="/onboarding" component={OnboardingWizard} />
      <Route path="/ai-analyst" component={AIAnalyst} />
      <Route path="/ai-harness" component={AiSettingsHub} />
      <Route path="/api-documentation" component={HelpHub} />
      <Route path="/storage-settings" component={StorageHub} />
      <Route path="/retention-settings" component={StorageHub} />
      <Route path="/siem-alerts" component={TriageHub} />
      <Route path="/detections" component={DetectionsHub} />
      <Route path="/queue" component={TriageHub} />
      <Route path="/access" component={AccessHub} />
      <Route path="/ai-settings" component={AiSettingsHub} />
      <Route path="/correlation-rules" component={DetectionsHub} />
      <Route path="/reference-sets" component={IntelHub} />
      <Route path="/detection-rules" component={DetectionsHub} />
      <Route path="/data-fields" component={DataFields} />
      <Route path="/log-sources" component={LogSources} />
      <Route path="/integrations" component={NotifyHub} />
      <Route path="/compliance" component={RiskHub} />
      <Route path="/sla-config" component={TenantsHub} />
      <Route path="/operations" component={OperationsHub} />
      <Route path="/soar-playbooks" component={SoarPlaybooks} />
      <Route path="/response" component={ResponseCenter} />
      <Route path="/response/runs/:id">{(params) => <ResponseRun key={params.id} />}</Route>
      <Route path="/attack-path" component={InvestigateHub} />
      <Route path="/roi-dashboard" component={MetricsHub} />
      <Route path="/dark-web-monitoring" component={IntelHub} />
      <Route path="/ueba" component={InvestigateHub} />
      <Route path="/billing" component={TenantsHub} />
      <Route path="/security-audit-logs" component={Roles} />
      <Route path="/api-keys" component={AccessHub} />
      <Route path="/ip-access-rules" component={AccessHub} />
      <Route path="/backup-dashboard" component={OperationsHub} />
      <Route path="/entity-profiling" component={InvestigateHub} />
      <Route path="/cases" component={CasesHub} />
      <Route path="/investigate" component={InvestigateHub} />
      <Route path="/help" component={HelpHub} />
      <Route path="/cases/:id">{(params) => <CaseDetail key={params.id} />}</Route>
      <Route path="/network-flow" component={InvestigateHub} />
      <Route path="/network-baseline" component={InvestigateHub} />
      <Route path="/deception" component={Deception} />
      <Route path="/federated-search" component={SearchHub} />
      <Route path="/support" component={HelpHub} />
      <Route path="/mobile" component={MobileDashboard} />
      <Route path="/mobile-install" component={MobileInstall} />
      <Route path="/mobile-app" component={MobileApp} />
      <Route path="/soc-command-center" component={DashboardsHub} />
      <Route path="/attack-chains" component={InvestigateHub} />
      <Route path="/purple-team" component={PurpleTeam} />
      <Route path="/log-simulator" component={LogSimulator} />
      <Route path="/threat-hunting" component={HuntingHub} />
      <Route path="/hunt-workbench" component={HuntingHub} />
      <Route path="/notebooks" component={HuntingHub} />
      <Route path="/breach-calculator" component={RiskHub} />
      <Route path="/soc-metrics" component={MetricsHub} />
      <Route path="/community-intel" component={IntelHub} />
      <Route path="/mitre-coverage" component={DetectionsHub} />
      <Route path="/agent-identity" component={AgentsHub} />
      <Route path="/executive-dashboard" component={MetricsHub} />
      <Route path="/supply-chain" component={IntelHub} />
      <Route path="/zero-trust" component={RiskHub} />
      <Route path="/cluster-management" component={StorageHub} />
      <Route path="/fleet-dashboard" component={OperationsHub} />
      <Route path="/agent-hub" component={AgentsHub} />
      <Route path="/vulnerability-overview" component={VulnerabilitiesHub} />
      <Route path="/sigma-rules" component={DetectionsHub} />
      <Route path="/suppression-rules" component={DetectionsHub} />
      <Route path="/sso-config" component={AccessHub} />
      <Route path="/scheduled-reports" component={NotifyHub} />
      <Route path="/custom-dashboards/:id" component={DashboardsHub} />
      <Route path="/custom-dashboards" component={DashboardsHub} />
      {/* The Dashboard Hub landing zone — same page, memorable address. */}
      <Route path="/dashboards" component={DashboardsHub} />
      <Route path="/data-export" component={StorageHub} />
      <Route path="/edr-integrations" component={EdrIntegrations} />
      <Route path="/file-watch-sources" component={FileWatchSources} />
      <Route path="/branding" component={TenantsHub} />
      <Route path="/update-center" component={SystemHub} />
      <Route path="/license" component={SystemHub} />
      <Route path="/certificates" component={SystemHub} />
      <Route path="/detection-content" component={DetectionsHub} />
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
