import { useState, useEffect } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useLocation, Link } from "wouter";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Badge } from "@/components/ui/badge";
import { 
  LayoutDashboard, 
  Activity, 
  Shield, 
  Users, 
  DollarSign,
  RefreshCw,
  AlertTriangle,
  Search,
  Workflow,
  Server,
  Target,
  Clock,
  FileText,
  Key,
  Globe,
  Terminal,
  Building2,
  Receipt,
  ClipboardCheck
} from "lucide-react";
import { Button } from "@/components/ui/button";
import SIEMNavigation from "@/components/SIEMNavigation";
import { WebSocketStatus } from "@/components/WebSocketStatus";

import Dashboard from "./dashboard";
import OperationsDashboard from "./operations-dashboard";
import SecurityDashboard from "./security-dashboard";
import SocDashboard from "./soc-dashboard";
import RoiDashboardPage from "./roi-dashboard";

const routeToTab: Record<string, string> = {
  "/dashboard": "overview",
  "/operations": "operations",
  "/security": "security",
  "/soc-view": "soc",
  "/roi-dashboard": "roi",
};

export default function UnifiedDashboard() {
  const [location, setLocation] = useLocation();
  const initialTab = routeToTab[location] || "overview";
  const [activeTab, setActiveTab] = useState(initialTab);
  const [refreshKey, setRefreshKey] = useState(0);

  useEffect(() => {
    const mappedTab = routeToTab[location];
    if (mappedTab && mappedTab !== activeTab) {
      setActiveTab(mappedTab);
    }
  }, [location]);

  const handleTabChange = (tab: string) => {
    setActiveTab(tab);
    const tabToRoute: Record<string, string> = {
      "overview": "/dashboard",
      "operations": "/operations", 
      "security": "/security",
      "soc": "/soc-view",
      "roi": "/roi-dashboard",
    };
    const newRoute = tabToRoute[tab];
    if (newRoute && newRoute !== location) {
      setLocation(newRoute);
    }
  };

  const handleRefresh = () => {
    setRefreshKey(prev => prev + 1);
  };

  return (
    <div className="min-h-screen bg-gray-50 dark:bg-gray-950">
      <SIEMNavigation title="Dashboard" />
      
      <div className="p-6">
        <div className="flex items-center justify-between mb-6">
          <div>
            <h1 className="text-3xl font-bold text-gray-900 dark:text-white">Dashboard</h1>
            <p className="text-gray-500 dark:text-gray-400 mt-1">Unified security operations center</p>
          </div>
          <div className="flex items-center gap-3">
            <WebSocketStatus />
            <Button 
              variant="outline" 
              size="sm" 
              onClick={handleRefresh}
              className="border-gray-700 text-gray-300 hover:bg-gray-800"
            >
              <RefreshCw className="h-4 w-4 mr-2" />
              Refresh All
            </Button>
          </div>
        </div>

        <Tabs value={activeTab} onValueChange={handleTabChange} className="space-y-6">
          <TabsList className="bg-gray-100 dark:bg-gray-900 border border-gray-200 dark:border-gray-800 p-1">
            <TabsTrigger 
              value="overview" 
              className="text-gray-600 dark:text-gray-400 data-[state=active]:bg-blue-600 data-[state=active]:text-white"
            >
              <LayoutDashboard className="h-4 w-4 mr-2" />
              Threat Overview
            </TabsTrigger>
            <TabsTrigger 
              value="operations" 
              className="text-gray-600 dark:text-gray-400 data-[state=active]:bg-blue-600 data-[state=active]:text-white"
            >
              <Activity className="h-4 w-4 mr-2" />
              Operations
            </TabsTrigger>
            <TabsTrigger 
              value="security" 
              className="text-gray-600 dark:text-gray-400 data-[state=active]:bg-blue-600 data-[state=active]:text-white"
            >
              <Shield className="h-4 w-4 mr-2" />
              Security
            </TabsTrigger>
            <TabsTrigger 
              value="soc" 
              className="text-gray-600 dark:text-gray-400 data-[state=active]:bg-blue-600 data-[state=active]:text-white"
            >
              <Users className="h-4 w-4 mr-2" />
              SOC
            </TabsTrigger>
            <TabsTrigger 
              value="roi" 
              className="text-gray-600 dark:text-gray-400 data-[state=active]:bg-blue-600 data-[state=active]:text-white"
            >
              <DollarSign className="h-4 w-4 mr-2" />
              ROI & Cost
            </TabsTrigger>
          </TabsList>

          <QuickLinks activeTab={activeTab} />

          <TabsContent value="overview" className="mt-0">
            <DashboardContent key={`overview-${refreshKey}`} />
          </TabsContent>

          <TabsContent value="operations" className="mt-0">
            <OperationsContent key={`ops-${refreshKey}`} />
          </TabsContent>

          <TabsContent value="security" className="mt-0">
            <SecurityContent key={`sec-${refreshKey}`} />
          </TabsContent>

          <TabsContent value="soc" className="mt-0">
            <SocContent key={`soc-${refreshKey}`} />
          </TabsContent>

          <TabsContent value="roi" className="mt-0">
            <RoiContent key={`roi-${refreshKey}`} />
          </TabsContent>
        </Tabs>
      </div>
    </div>
  );
}

const quickLinksConfig: Record<string, Array<{ label: string; href: string; icon: any }>> = {
  overview: [
    { label: "Offenses", href: "/offenses", icon: AlertTriangle },
    { label: "Log Search", href: "/log-search", icon: Search },
    { label: "ExQL Explorer", href: "/exql", icon: Terminal },
    { label: "SOAR Playbooks", href: "/soar-playbooks", icon: Workflow },
  ],
  operations: [
    { label: "Log Sources", href: "/log-sources", icon: Server },
    { label: "Correlation Rules", href: "/correlation-rules", icon: Target },
    { label: "Threat Intelligence", href: "/threat-intel", icon: Globe },
    { label: "SLA Config", href: "/sla-config", icon: Clock },
  ],
  security: [
    { label: "Security Audit Logs", href: "/security-audit-logs", icon: FileText },
    { label: "API Keys", href: "/api-keys", icon: Key },
    { label: "IP Access Rules", href: "/ip-access-rules", icon: Globe },
  ],
  soc: [
    { label: "Offenses", href: "/offenses", icon: AlertTriangle },
    { label: "SOAR Playbooks", href: "/soar-playbooks", icon: Workflow },
    { label: "Tenants", href: "/tenants", icon: Building2 },
  ],
  roi: [
    { label: "Billing Dashboard", href: "/billing", icon: Receipt },
    { label: "Compliance", href: "/compliance", icon: ClipboardCheck },
  ],
};

function QuickLinks({ activeTab }: { activeTab: string }) {
  const links = quickLinksConfig[activeTab] || [];
  return (
    <div className="flex items-center gap-2 -mt-4 mb-2">
      <span className="text-xs text-gray-500 mr-1">Quick:</span>
      {links.map((link) => {
        const Icon = link.icon;
        return (
          <Link key={link.href} href={link.href}>
            <Badge
              variant="outline"
              className="cursor-pointer border-gray-700 text-gray-300 hover:bg-gray-800 hover:text-cyan-400 hover:border-cyan-400/40 transition-colors text-xs px-2.5 py-1 gap-1.5"
            >
              <Icon className="h-3 w-3" />
              {link.label}
            </Badge>
          </Link>
        );
      })}
    </div>
  );
}

function DashboardContent() {
  return (
    <div className="dashboard-embed [&>div>nav]:hidden [&>div>header]:hidden [&>div>.min-h-screen]:min-h-0 [&>div>.min-h-screen]:bg-transparent">
      <Dashboard />
    </div>
  );
}

function OperationsContent() {
  return (
    <div className="operations-embed [&>div>nav]:hidden [&>div>header]:hidden [&>div>.min-h-screen]:min-h-0 [&>div>.min-h-screen]:bg-transparent">
      <OperationsDashboard />
    </div>
  );
}

function SecurityContent() {
  return (
    <div className="security-embed [&>div>nav]:hidden [&>div>header]:hidden [&>div>.min-h-screen]:min-h-0 [&>div>.min-h-screen]:bg-transparent">
      <SecurityDashboard />
    </div>
  );
}

function SocContent() {
  return (
    <div className="soc-embed [&>div>nav]:hidden [&>div>header]:hidden [&>div>.min-h-screen]:min-h-0 [&>div>.min-h-screen]:bg-transparent">
      <SocDashboard />
    </div>
  );
}

function RoiContent() {
  return (
    <RoleGuard minimum="analyst" fallback="page">
      <div className="roi-embed [&>div>nav]:hidden [&>div>header]:hidden [&>div>.min-h-screen]:min-h-0 [&>div>.min-h-screen]:bg-transparent">
        <RoiDashboardPage />
      </div>
    </RoleGuard>
  );
}
