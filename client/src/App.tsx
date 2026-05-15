import { Switch, Route, useLocation } from "wouter";
import { useEffect } from "react";
import { queryClient } from "./lib/queryClient";
import { QueryClientProvider, useQuery } from "@tanstack/react-query";
import { Toaster } from "@/components/ui/toaster";
import { TooltipProvider } from "@/components/ui/tooltip";
import { useAuth } from "@/hooks/useAuth";
import { WebSocketProvider } from "@/hooks/use-websocket";
import NotFound from "@/pages/not-found";
import LoginPage from "@/pages/login";
import Home from "@/pages/home";
import UnifiedDashboard from "@/pages/unified-dashboard";
import Tenants from "@/pages/tenants";
import AiModels from "@/pages/ai-models";
import AiTaskAssignments from "@/pages/ai-task-assignments";
import LogSearch from "@/pages/log-search";
import ExQLExplorer from "@/pages/exql-explorer";
import ThreatIntelHub from "@/pages/threat-intel";
import SavedSearchesPage from "@/pages/saved-searches";
import LogManagement from "@/pages/log-management";
import Users from "@/pages/users";
import Assets from "@/pages/assets";
import Agents from "@/pages/agents";
import Roles from "@/pages/roles";
import Notifications from "@/pages/notifications";
import NetworkHierarchy from "@/pages/network-hierarchy";
import MFASetup from "@/pages/mfa-setup";
import Offenses from "@/pages/offenses";
import OffenseDetail from "@/pages/offense-detail";
import Artifacts from "@/pages/artifacts";
import IOCManagement from "@/pages/ioc-management";
import OnboardingWizard from "@/pages/onboarding";
import AIAnalyst from "@/pages/ai-analyst";
import AiHarness from "@/pages/ai-harness";
import APIDocumentation from "@/pages/api-documentation";
import StorageSettings from "@/pages/storage-settings";
import RetentionSettings from "@/pages/retention-settings";
import SIEMAlerts from "@/pages/siem-alerts";
import CorrelationRules from "@/pages/correlation-rules";
import DataFields from "@/pages/data-fields";
import LogSources from "@/pages/log-sources";
import Integrations from "@/pages/integrations";
import Compliance from "@/pages/compliance";
import SLAConfig from "@/pages/sla-config";
import SoarPlaybooks from "@/pages/soar-playbooks";
import AttackPath from "@/pages/attack-path";
import DarkWebMonitoring from "@/pages/dark-web-monitoring";
import Ueba from "@/pages/ueba";
import BillingDashboard from "@/pages/billing-dashboard";
import Observability from "@/pages/observability";
import SecurityAuditLogs from "@/pages/security-audit-logs";
import SecurityDashboard from "@/pages/security-dashboard";
import ApiKeys from "./pages/api-keys";
import IpAccessRules from "./pages/ip-access-rules";
import BackupDashboard from "./pages/backup-dashboard";
import EntityProfiling from "./pages/entity-profiling";
import Cases from "@/pages/cases";
import CaseDetail from "@/pages/case-detail";
import NetworkFlow from "@/pages/network-flow";
import Deception from "@/pages/deception";
import FederatedSearch from "@/pages/federated-search";
import MobileDashboard from "@/pages/mobile-dashboard";
import MobileInstall from "@/pages/mobile-install";
import AttackChains from "@/pages/attack-chains";
import ThreatHunting from "@/pages/threat-hunting";
import BreachCalculator from "@/pages/breach-calculator";
import SOCMetrics from "@/pages/soc-metrics";
import CommunityIntel from "@/pages/community-intel";
import MitreCoverage from "@/pages/mitre-coverage";
import ExecutiveDashboard from "@/pages/executive-dashboard";
import SupplyChain from "@/pages/supply-chain";
import ZeroTrust from "@/pages/zero-trust";
import ClusterManagement from "@/pages/cluster-management";
import FleetDashboard from "@/pages/fleet-dashboard";
import UpdateCenter from "@/pages/update-center";
import SupportPage from "@/pages/support";
import LicensePage from "@/pages/license";
import PurpleTeam from "@/pages/purple-team";
import SocCommandCenter from "@/pages/soc-command-center";
import AppShell from "@/components/AppShell";
import Dashboard from "@/pages/dashboard";
import OperationsDashboard from "@/pages/operations-dashboard";
import RoiDashboard from "@/pages/roi-dashboard";
import SocDashboard from "@/pages/soc-dashboard";

// Redirect component for /soc route to maintain backward compatibility
function SocRedirect() {
  const [, setLocation] = useLocation();

  useEffect(() => {
    setLocation('/soc-view');
  }, [setLocation]);

  // Show brief loading message while redirecting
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
  const userData = user as { id?: string; tenantId?: string } | undefined;

  const { data: licenseStatus, isLoading: licenseLoading } = useQuery<{
    valid: boolean;
    type: string;
  }>({
    queryKey: ["/api/license/status"],
    enabled: isAuthenticated,
    staleTime: 5 * 60 * 1000,
    retry: false,
  });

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

  // Authenticated but no valid license — show license activation wall
  if (licenseStatus && !licenseStatus.valid) {
    return (
      <Switch>
        <Route path="/license" component={LicensePage} />
        <Route component={LicensePage} />
      </Switch>
    );
  }

  return (
    <WebSocketProvider userId={userData?.id} tenantId={userData?.tenantId || userData?.id}>
    <AppShell>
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
      <Route path="/exql" component={ExQLExplorer} />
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
      <Route path="/onboarding" component={OnboardingWizard} />
      <Route path="/ai-analyst" component={AIAnalyst} />
      <Route path="/ai-harness" component={AiHarness} />
      <Route path="/api-documentation" component={APIDocumentation} />
      <Route path="/storage-settings" component={StorageSettings} />
      <Route path="/retention-settings" component={RetentionSettings} />
      <Route path="/siem-alerts" component={SIEMAlerts} />
      <Route path="/correlation-rules" component={CorrelationRules} />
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
      <Route path="/security-audit-logs" component={SecurityAuditLogs} />
      <Route path="/api-keys" component={ApiKeys} />
      <Route path="/ip-access-rules" component={IpAccessRules} />
      <Route path="/backup-dashboard" component={BackupDashboard} />
      <Route path="/entity-profiling" component={EntityProfiling} />
      <Route path="/soc-view" component={SocDashboard} />
      <Route path="/soc" component={SocRedirect} />
      <Route path="/cases" component={Cases} />
      <Route path="/cases/:id" component={CaseDetail} />
      <Route path="/network-flow" component={NetworkFlow} />
      <Route path="/deception" component={Deception} />
      <Route path="/federated-search" component={FederatedSearch} />
      <Route path="/support" component={SupportPage} />
      <Route path="/mobile" component={MobileDashboard} />
      <Route path="/mobile-install" component={MobileInstall} />
      <Route path="/soc-command-center" component={SocCommandCenter} />
      <Route path="/attack-chains" component={AttackChains} />
      <Route path="/purple-team" component={PurpleTeam} />
      <Route path="/threat-hunting" component={ThreatHunting} />
      <Route path="/breach-calculator" component={BreachCalculator} />
      <Route path="/soc-metrics" component={SOCMetrics} />
      <Route path="/community-intel" component={CommunityIntel} />
      <Route path="/mitre-coverage" component={MitreCoverage} />
      <Route path="/executive-dashboard" component={ExecutiveDashboard} />
      <Route path="/supply-chain" component={SupplyChain} />
      <Route path="/zero-trust" component={ZeroTrust} />
      <Route path="/cluster-management" component={ClusterManagement} />
      <Route path="/fleet-dashboard" component={FleetDashboard} />
      <Route path="/about" component={UpdateCenter} />
      <Route path="/update-center" component={UpdateCenter} />
      <Route path="/license" component={LicensePage} />
      <Route component={NotFound} />
    </Switch>
    </AppShell>
    </WebSocketProvider>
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
