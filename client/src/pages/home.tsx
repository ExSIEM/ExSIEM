import { useState } from "react";
import { useAuth } from "@/hooks/useAuth";
import { useQuery, useMutation } from "@tanstack/react-query";
import { ThemeToggle } from "@/components/ui/theme-toggle";
import { EnhancedThemeToggle } from "@/components/ui/enhanced-theme-toggle";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Skeleton } from "@/components/ui/skeleton";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import { Link, useLocation } from "wouter";
import BrandLogo from "@/components/BrandLogo";
import {
  Shield,
  Search,
  Brain,
  AlertTriangle,
  BarChart,
  Users,
  FileText,
  Settings,
  LogOut,
  Activity,
  HardDrive,
  Bell,
  UserCheck,
  MapPin,
  KeyRound,
  Target,
  Rocket,
  ChevronDown,
  Database,
  Calendar,
  Zap,
  GitBranch,
  DollarSign,
  Eye,
  EyeOff,
  User,
  Server,
  Globe,
  Smartphone,
  Lock,
  LifeBuoy,
  Cpu,
  Swords,
  Radio,
  CrosshairIcon
} from "lucide-react";

interface SystemStatus {
  systemStatus: string;
  aiModelsActive: number;
  aiModelsTotal: number;
  recentAlerts: number;
  threatScore: number;
}

export default function Home() {
  const { user } = useAuth();
  const [, setLocation] = useLocation();
  const { toast } = useToast();
  const [showChangePassword, setShowChangePassword] = useState(false);
  const [cpCurrentPassword, setCpCurrentPassword] = useState("");
  const [cpNewPassword, setCpNewPassword] = useState("");
  const [cpConfirmPassword, setCpConfirmPassword] = useState("");
  const [cpShowCurrent, setCpShowCurrent] = useState(false);
  const [cpShowNew, setCpShowNew] = useState(false);

  const changePasswordMutation = useMutation({
    mutationFn: async () => {
      return apiJson("/api/auth/change-password", "POST", {
        currentPassword: cpCurrentPassword,
        newPassword: cpNewPassword,
      });
    },
    onSuccess: () => {
      setShowChangePassword(false);
      setCpCurrentPassword(""); setCpNewPassword(""); setCpConfirmPassword("");
      toast({ title: "Password changed", description: "Your password has been updated successfully." });
    },
    onError: (err: any) => {
      toast({ title: "Error", description: err?.message || "Failed to change password", variant: "destructive" });
    },
  });

  const { data: systemStatus, isLoading: statusLoading } = useQuery<SystemStatus>({
    queryKey: ['/api/system-status'],
    refetchInterval: 30000, // Refresh every 30 seconds
  });

  const quickActions = [
    // Setup and Configuration
    {
      title: "MSSP Onboarding",
      description: "Complete setup wizard for new MSSP businesses",
      icon: Rocket,
      href: "/onboarding",
      color: "bg-green-100 text-green-600 dark:bg-green-900/20"
    },
    // Primary Security Analyst Workflows
    {
      title: "AI Analyst",
      description: "Let AI dig deeper into offenses and logs with expert analysis",
      icon: Brain,
      href: "/ai-analyst",
      color: "bg-purple-100 text-purple-600 dark:bg-purple-900/20"
    },
    {
      title: "AI Harness",
      description: "Hardware-adaptive model routing, output validation, and analyst feedback loop",
      icon: Cpu,
      href: "/ai-harness",
      color: "bg-indigo-100 text-indigo-600 dark:bg-indigo-900/20"
    },
    {
      title: "Security Offenses",
      description: "Investigate security incidents and track threat artifacts",
      icon: AlertTriangle,
      href: "/offenses",
      color: "bg-red-100 text-red-600 dark:bg-red-900/20"
    },
    {
      title: "SOC Command Center",
      description: "Real-time live operations center — breach risk, attack queues, analyst load",
      icon: Radio,
      href: "/soc-command-center",
      color: "bg-rose-100 text-rose-600 dark:bg-rose-900/20"
    },
    {
      title: "AI Log Search",
      description: "Search security logs with natural language queries",
      icon: Search,
      href: "/log-search",
      color: "bg-blue-100 text-blue-600 dark:bg-blue-900/20"
    },
    {
      title: "IOC Management",
      description: "Manage indicators of compromise and reference sets",
      icon: Target,
      href: "/ioc-management",
      color: "bg-purple-100 text-purple-600 dark:bg-purple-900/20"
    },
    {
      title: "Artifact Management",
      description: "View and manage digital artifacts with retention controls",
      icon: FileText,
      href: "/artifacts",
      color: "bg-orange-100 text-orange-600 dark:bg-orange-900/20"
    },
    {
      title: "SOC Dashboard",
      description: "Real-time security operations center with threat visualization",
      icon: Activity,
      href: "/soc",
      color: "bg-cyan-100 text-cyan-600 dark:bg-cyan-900/20",
      isDropdown: true,
      dropdownOptions: [
        { label: "Security Overview", href: "/security?view=overview", testId: "menu-dashboard-overview" },
        { label: "SOC Operations", href: "/security?view=soc", testId: "menu-dashboard-soc" },
        { label: "Custom Dashboards", href: "/security?view=custom", testId: "menu-dashboard-custom" },
        { label: "Security Logs", href: "/security?view=logs", testId: "menu-dashboard-logs" }
      ]
    },
    {
      title: "Security Center",
      description: "Monitor platform security and audit logs",
      icon: Shield,
      href: "/security",
      color: "bg-red-100 text-red-600 dark:bg-red-900/20"
    },
    {
      title: "Asset Inventory",
      description: "Manage network assets and mobile devices",
      icon: HardDrive,
      href: "/assets",
      color: "bg-indigo-100 text-indigo-600 dark:bg-indigo-900/20"
    },
    // Supporting Security Functions
    {
      title: "Network Hierarchy",
      description: "Manage network topology and asset inventory",
      icon: MapPin,
      href: "/network-hierarchy",
      color: "bg-emerald-100 text-emerald-600 dark:bg-emerald-900/20"
    },
    {
      title: "MFA Security",
      description: "Configure multi-factor authentication",
      icon: KeyRound,
      href: "/mfa-setup",
      color: "bg-cyan-100 text-cyan-600 dark:bg-cyan-900/20"
    },
    {
      title: "Dashboard",
      description: "View threat analytics and system metrics",
      icon: BarChart,
      href: "/dashboard",
      color: "bg-green-100 text-green-600 dark:bg-green-900/20"
    },
    {
      title: "Notifications",
      description: "Configure alert channels and mobile notifications",
      icon: Bell,
      href: "/notifications",
      color: "bg-yellow-100 text-yellow-600 dark:bg-yellow-900/20"
    },
    {
      title: "API Documentation",
      description: "View comprehensive API guides and OpenAPI specifications",
      icon: FileText,
      href: "/api-documentation",
      color: "bg-gray-100 text-gray-600 dark:bg-gray-900/20"
    },
    // Technical Infrastructure
    {
      title: "AI Models",
      description: "Configure and monitor AI model performance",
      icon: Brain,
      href: "/ai-models", 
      color: "bg-purple-100 text-purple-600 dark:bg-purple-900/20"
    },
    {
      title: "Storage Settings",
      description: "Configure cloud storage backends (GCS, S3, Azure)",
      icon: Database,
      href: "/storage-settings",
      color: "bg-cyan-100 text-cyan-600 dark:bg-cyan-900/20"
    },
    {
      title: "Retention Settings",
      description: "Configure data lifecycle and compliance retention policies",
      icon: Calendar,
      href: "/retention-settings",
      color: "bg-amber-100 text-amber-600 dark:bg-amber-900/20"
    },
    // New Tier 1-3 Features
    {
      title: "Case Management",
      description: "Full SOC workflow: assign, track SLA, collect evidence, escalate",
      icon: FileText,
      href: "/cases",
      color: "bg-blue-100 text-blue-600 dark:bg-blue-900/20"
    },
    {
      title: "Network Flow Analysis",
      description: "NetFlow/IPFIX traffic analysis with anomaly detection",
      icon: Activity,
      href: "/network-flow",
      color: "bg-cyan-100 text-cyan-600 dark:bg-cyan-900/20"
    },
    {
      title: "Deception Layer",
      description: "Honeypots, honey tokens, and attacker intelligence",
      icon: Eye,
      href: "/deception",
      color: "bg-red-100 text-red-600 dark:bg-red-900/20"
    },
    {
      title: "Attack Chain Predictor",
      description: "Real-time MITRE kill chain tracking and next-move prediction",
      icon: GitBranch,
      href: "/attack-chains",
      color: "bg-orange-100 text-orange-600 dark:bg-orange-900/20"
    },
    {
      title: "Purple Team Simulator",
      description: "Inject 30+ MITRE ATT&CK scenarios and score detection coverage live",
      icon: Swords,
      href: "/purple-team",
      color: "bg-purple-100 text-purple-600 dark:bg-purple-900/20"
    },
    {
      title: "Threat Hunting",
      description: "Hypothesis-driven hunting with AI evidence analysis",
      icon: Search,
      href: "/threat-hunting",
      color: "bg-purple-100 text-purple-600 dark:bg-purple-900/20"
    },
    {
      title: "Breach Calculator",
      description: "GDPR/HIPAA/CCPA/PCI regulatory fine exposure calculator",
      icon: DollarSign,
      href: "/breach-calculator",
      color: "bg-yellow-100 text-yellow-600 dark:bg-yellow-900/20"
    },
    {
      title: "SOC Metrics",
      description: "Analyst leaderboard, rank progression, and achievement badges",
      icon: Zap,
      href: "/soc-metrics",
      color: "bg-emerald-100 text-emerald-600 dark:bg-emerald-900/20"
    },
    {
      title: "Community Intel",
      description: "Opt-in anonymous IOC sharing with 47,000+ ExSIEM installations",
      icon: Users,
      href: "/community-intel",
      color: "bg-indigo-100 text-indigo-600 dark:bg-indigo-900/20"
    },
    {
      title: "Cluster Management",
      description: "Manage distributed ingest nodes, AI endpoint pool, and deployment topology",
      icon: Server,
      href: "/cluster-management",
      color: "bg-slate-100 text-slate-600 dark:bg-slate-900/20"
    },
    {
      title: "Fleet Dashboard",
      description: "Central pane of glass — live metrics, EPS trends, and alerts across all ExSIEM nodes",
      icon: Globe,
      href: "/fleet-dashboard",
      color: "bg-blue-100 text-blue-600 dark:bg-blue-900/20"
    },
    {
      title: "Mobile App",
      description: "Install ExSIEM on iOS or Android — manage your SIEM and get offense push notifications",
      icon: Smartphone,
      href: "/mobile-install",
      color: "bg-rose-100 text-rose-600 dark:bg-rose-900/20"
    },
    {
      title: "Support",
      description: "Register your installation for support access and view your support tier",
      icon: LifeBuoy,
      href: "/support",
      color: "bg-sky-100 text-sky-600 dark:bg-sky-900/20"
    },
    {
      title: "Federated Search",
      description: "Search across multiple ExSIEM instances simultaneously",
      icon: Search,
      href: "/federated-search",
      color: "bg-teal-100 text-teal-600 dark:bg-teal-900/20"
    },
    // SIEM Operations
    {
      title: "SIEM Alerts",
      description: "Manage security alerts and incident response",
      icon: AlertTriangle,
      href: "/siem-alerts",
      color: "bg-red-100 text-red-600 dark:bg-red-900/20"
    },
    {
      title: "Correlation Rules",
      description: "Configure threat detection and correlation logic",
      icon: Target,
      href: "/correlation-rules",
      color: "bg-purple-100 text-purple-600 dark:bg-purple-900/20"
    },
    {
      title: "Data Fields",
      description: "Manage log field definitions for correlation and analysis",
      icon: Database,
      href: "/data-fields",
      color: "bg-cyan-100 text-cyan-600 dark:bg-cyan-900/20"
    },
    {
      title: "Log Sources",
      description: "Manage log ingestion from servers and devices",
      icon: Activity,
      href: "/log-sources",
      color: "bg-blue-100 text-blue-600 dark:bg-blue-900/20"
    },
    {
      title: "Integrations",
      description: "Connect to SOAR, ticketing, and external systems",
      icon: Settings,
      href: "/integrations",
      color: "bg-green-100 text-green-600 dark:bg-green-900/20"
    },
    {
      title: "Compliance",
      description: "SOC 2, HIPAA, PCI-DSS, and NIST compliance reports",
      icon: FileText,
      href: "/compliance",
      color: "bg-indigo-100 text-indigo-600 dark:bg-indigo-900/20"
    },
    {
      title: "Operations Dashboard",
      description: "Real-time SIEM health monitoring and metrics",
      icon: Activity,
      href: "/operations",
      color: "bg-teal-100 text-teal-600 dark:bg-teal-900/20"
    },
    {
      title: "Tenants", 
      description: "Manage multi-tenant configurations",
      icon: Users,
      href: "/tenants",
      color: "bg-orange-100 text-orange-600 dark:bg-orange-900/20"
    },
    // Advanced Security Features
    {
      title: "SOAR Playbooks",
      description: "Automated security response with orchestration playbooks",
      icon: Zap,
      href: "/soar-playbooks",
      color: "bg-violet-100 text-violet-600 dark:bg-violet-900/20"
    },
    {
      title: "Attack Path",
      description: "Visualize attack progression and lateral movement",
      icon: GitBranch,
      href: "/attack-path",
      color: "bg-red-100 text-red-600 dark:bg-red-900/20"
    },
    {
      title: "ROI Dashboard",
      description: "Track security value and cost savings metrics",
      icon: DollarSign,
      href: "/roi-dashboard",
      color: "bg-green-100 text-green-600 dark:bg-green-900/20"
    },
    {
      title: "Dark Web Monitoring",
      description: "Monitor for credential leaks and dark web mentions",
      icon: Eye,
      href: "/dark-web-monitoring",
      color: "bg-gray-100 text-gray-600 dark:bg-gray-900/20"
    },
    {
      title: "API Keys",
      description: "Manage API keys for programmatic access",
      icon: KeyRound,
      href: "/api-keys",
      color: "bg-amber-100 text-amber-600 dark:bg-amber-900/20"
    },
    {
      title: "IP Access Rules",
      description: "Manage IP allow/block lists for access control",
      icon: Shield,
      href: "/ip-access-rules",
      color: "bg-rose-100 text-rose-600 dark:bg-rose-900/20"
    },
    {
      title: "Backup & Recovery",
      description: "Export data and manage cloud backups",
      icon: Database,
      href: "/backup-dashboard",
      color: "bg-sky-100 text-sky-600 dark:bg-sky-900/20"
    },
    {
      title: "UEBA",
      description: "User behavior analytics and insider threat detection",
      icon: User,
      href: "/ueba",
      color: "bg-amber-100 text-amber-600 dark:bg-amber-900/20"
    },
    {
      title: "Entity Profiling",
      description: "ML-powered entity stitching across artifacts, IOCs, and logs",
      icon: Brain,
      href: "/entity-profiling",
      color: "bg-violet-100 text-violet-600 dark:bg-violet-900/20"
    },
    // Administrative Functions (Admin Only)
    {
      title: "User Management",
      description: "Manage analyst accounts and permissions",
      icon: Settings,
      href: "/users",
      color: "bg-teal-100 text-teal-600 dark:bg-teal-900/20",
      adminOnly: true
    },
    {
      title: "Role Management",
      description: "Configure user roles and permissions",
      icon: UserCheck,
      href: "/roles",
      color: "bg-pink-100 text-pink-600 dark:bg-pink-900/20",
      adminOnly: true
    }
  ];

  return (
    <div className="min-h-screen bg-gray-50 dark:bg-gray-900">
      {/* Header */}
      <header className="border-b bg-white dark:bg-gray-800 shadow-sm">
        <div className="container mx-auto px-4 py-4 flex justify-between items-center">
          <div className="flex items-center space-x-3">
            <BrandLogo variant="full" size="md" />
          </div>
          <div className="flex items-center space-x-4">
{user ? (
              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <Button variant="outline" className="flex items-center space-x-2">
                    <User className="h-4 w-4" />
                    <span className="hidden sm:inline">
                      {(user as any).firstName || (user as any).email || 'Account'}
                    </span>
                    <ChevronDown className="h-3 w-3" />
                  </Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end" className="w-52">
                  <div className="px-3 py-2 text-sm">
                    <p className="font-medium text-gray-900 dark:text-white truncate">
                      {(user as any).firstName && (user as any).lastName
                        ? `${(user as any).firstName} ${(user as any).lastName}`
                        : (user as any).email || 'Analyst'}
                    </p>
                    <p className="text-xs text-gray-500 capitalize">{(user as any).role || 'analyst'}</p>
                  </div>
                  <DropdownMenuSeparator />
                  <DropdownMenuItem onClick={() => setShowChangePassword(true)}>
                    <Lock className="mr-2 h-4 w-4" />
                    Change Password
                  </DropdownMenuItem>
                  <DropdownMenuItem asChild>
                    <Link href="/mfa-setup" className="flex items-center cursor-pointer">
                      <KeyRound className="mr-2 h-4 w-4" />
                      Two-Factor Auth (2FA)
                    </Link>
                  </DropdownMenuItem>
                  <DropdownMenuSeparator />
                  <DropdownMenuItem onClick={() => window.location.href = '/api/logout'} className="text-red-600 dark:text-red-400">
                    <LogOut className="mr-2 h-4 w-4" />
                    Logout
                  </DropdownMenuItem>
                </DropdownMenuContent>
              </DropdownMenu>
            ) : null}
            <EnhancedThemeToggle variant="prominent" showLabel />
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main className="container mx-auto px-4 py-8">
        {/* Welcome Section */}
        <div className="mb-8">
          <h2 className="text-3xl font-bold text-gray-900 dark:text-white mb-2">
            Welcome to ExSIEM
          </h2>
          <p className="text-gray-600 dark:text-gray-300">
            Your open source cybersecurity threat intelligence platform is ready. 
            Choose an action below to get started with threat analysis.
          </p>
        </div>

        {/* Status Overview */}
        <div className="grid md:grid-cols-4 gap-4 mb-8">
          <Link href="/security">
            <Card className="cursor-pointer hover:shadow-lg transition-shadow duration-200 h-full" data-testid="card-system-status">
              <CardContent className="p-4">
                <div className="flex items-center space-x-2">
                  <Activity className={`h-5 w-5 ${systemStatus?.systemStatus === 'online' ? 'text-green-600' : 'text-red-600'}`} />
                  <div>
                    <p className="text-sm font-medium text-gray-600 dark:text-gray-300">System Status</p>
                    {statusLoading ? (
                      <Skeleton className="h-6 w-16" />
                    ) : (
                      <p className={`text-lg font-bold ${systemStatus?.systemStatus === 'online' ? 'text-green-600' : 'text-red-600'}`} data-testid="text-system-status">
                        {systemStatus?.systemStatus === 'online' ? 'Online' : 'Offline'}
                      </p>
                    )}
                  </div>
                </div>
              </CardContent>
            </Card>
          </Link>
          
          <Link href="/ai-models">
            <Card className="cursor-pointer hover:shadow-lg transition-shadow duration-200 h-full" data-testid="card-ai-models">
              <CardContent className="p-4">
                <div className="flex items-center space-x-2">
                  <Brain className="h-5 w-5 text-blue-600" />
                  <div>
                    <p className="text-sm font-medium text-gray-600 dark:text-gray-300">AI Models</p>
                    {statusLoading ? (
                      <Skeleton className="h-6 w-16" />
                    ) : (
                      <p className="text-lg font-bold text-blue-600" data-testid="text-ai-models">
                        {systemStatus?.aiModelsActive || 0} Active
                      </p>
                    )}
                  </div>
                </div>
              </CardContent>
            </Card>
          </Link>
          
          <Link href="/offenses">
            <Card className="cursor-pointer hover:shadow-lg transition-shadow duration-200 h-full" data-testid="card-recent-alerts">
              <CardContent className="p-4">
                <div className="flex items-center space-x-2">
                  <AlertTriangle className={`h-5 w-5 ${(systemStatus?.recentAlerts || 0) > 0 ? 'text-orange-600' : 'text-gray-400'}`} />
                  <div>
                    <p className="text-sm font-medium text-gray-600 dark:text-gray-300">Recent Alerts</p>
                    {statusLoading ? (
                      <Skeleton className="h-6 w-16" />
                    ) : (
                      <p className={`text-lg font-bold ${(systemStatus?.recentAlerts || 0) > 0 ? 'text-orange-600' : 'text-gray-500'}`} data-testid="text-recent-alerts">
                        {systemStatus?.recentAlerts || 0} {(systemStatus?.recentAlerts || 0) === 1 ? 'Alert' : 'Alerts'}
                      </p>
                    )}
                  </div>
                </div>
              </CardContent>
            </Card>
          </Link>
          
          <Link href="/dashboard">
            <Card className="cursor-pointer hover:shadow-lg transition-shadow duration-200 h-full" data-testid="card-threat-score">
              <CardContent className="p-4">
                <div className="flex items-center space-x-2">
                  <Shield className={`h-5 w-5 ${(systemStatus?.threatScore || 0) >= 7 ? 'text-red-600' : (systemStatus?.threatScore || 0) >= 4 ? 'text-orange-600' : 'text-green-600'}`} />
                  <div>
                    <p className="text-sm font-medium text-gray-600 dark:text-gray-300">Threat Score</p>
                    {statusLoading ? (
                      <Skeleton className="h-6 w-16" />
                    ) : (
                      <p className={`text-lg font-bold ${(systemStatus?.threatScore || 0) >= 7 ? 'text-red-600' : (systemStatus?.threatScore || 0) >= 4 ? 'text-orange-600' : 'text-green-600'}`} data-testid="text-threat-score">
                        {systemStatus?.threatScore?.toFixed(1) || '0.0'}/10
                      </p>
                    )}
                  </div>
                </div>
              </CardContent>
            </Card>
          </Link>
        </div>

        {/* Quick Actions */}
        <div className="mb-8">
          <h3 className="text-xl font-bold text-gray-900 dark:text-white mb-4">Quick Actions</h3>
          <div className="grid md:grid-cols-2 lg:grid-cols-4 gap-4">
            {quickActions
              .filter(action => !action.adminOnly || (user as any)?.role === 'admin')
              .map((action, index) => (
                action.isDropdown ? (
                  <DropdownMenu key={index}>
                    <DropdownMenuTrigger asChild>
                      <Card className="cursor-pointer hover:shadow-lg transition-shadow duration-200 h-full">
                        <CardHeader className="pb-3">
                          <div className={`w-12 h-12 rounded-lg ${action.color} flex items-center justify-center mb-2`}>
                            <action.icon className="h-6 w-6" />
                          </div>
                          <CardTitle className="text-lg flex items-center justify-between">
                            {action.title}
                            <ChevronDown className="h-4 w-4 ml-2" />
                          </CardTitle>
                        </CardHeader>
                        <CardContent className="pt-0">
                          <CardDescription className="text-sm">
                            {action.description}
                          </CardDescription>
                        </CardContent>
                      </Card>
                    </DropdownMenuTrigger>
                    <DropdownMenuContent align="start">
                      {action.dropdownOptions?.map((option, optionIndex) => (
                        <DropdownMenuItem key={optionIndex} asChild>
                          <Link href={option.href} data-testid={option.testId}>
                            {option.label}
                          </Link>
                        </DropdownMenuItem>
                      ))}
                    </DropdownMenuContent>
                  </DropdownMenu>
                ) : (
                  <Link key={index} href={action.href}>
                    <Card className="cursor-pointer hover:shadow-lg transition-shadow duration-200 h-full">
                      <CardHeader className="pb-3">
                        <div className={`w-12 h-12 rounded-lg ${action.color} flex items-center justify-center mb-2`}>
                          <action.icon className="h-6 w-6" />
                        </div>
                        <CardTitle className="text-lg">{action.title}</CardTitle>
                      </CardHeader>
                      <CardContent className="pt-0">
                        <CardDescription className="text-sm">
                          {action.description}
                        </CardDescription>
                      </CardContent>
                    </Card>
                  </Link>
                )
              ))}
          </div>
        </div>

        {/* Recent Activity */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center space-x-2">
              <FileText className="h-5 w-5" />
              <span>Recent Activity</span>
            </CardTitle>
            <CardDescription>
              Latest threat detection and analysis activities
            </CardDescription>
          </CardHeader>
          <CardContent>
            <div className="space-y-4">
              <Link href="/ai-analyst" data-testid="activity-critical-threat">
                <div className="flex items-center justify-between p-3 rounded-lg bg-gray-50 dark:bg-gray-800 cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700 transition-colors duration-200">
                  <div className="flex items-center space-x-3">
                    <div className="w-2 h-2 bg-red-500 rounded-full"></div>
                    <div>
                      <p className="font-medium text-gray-900 dark:text-white">
                        Critical threat detected in network logs
                      </p>
                      <p className="text-sm text-gray-500 dark:text-gray-400">
                        APT29 lateral movement patterns identified
                      </p>
                    </div>
                  </div>
                  <Badge variant="destructive">Critical</Badge>
                </div>
              </Link>
              
              <Link href="/ioc-management" data-testid="activity-malware-blocked">
                <div className="flex items-center justify-between p-3 rounded-lg bg-gray-50 dark:bg-gray-800 cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700 transition-colors duration-200">
                  <div className="flex items-center space-x-3">
                    <div className="w-2 h-2 bg-orange-500 rounded-full"></div>
                    <div>
                      <p className="font-medium text-gray-900 dark:text-white">
                        Malware C&C activity blocked
                      </p>
                      <p className="text-sm text-gray-500 dark:text-gray-400">
                        8 IOCs matched MISP database
                      </p>
                    </div>
                  </div>
                  <Badge variant="outline">High</Badge>
                </div>
              </Link>
              
              <Link href="/ai-models" data-testid="activity-ai-performance">
                <div className="flex items-center justify-between p-3 rounded-lg bg-gray-50 dark:bg-gray-800 cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700 transition-colors duration-200">
                  <div className="flex items-center space-x-3">
                    <div className="w-2 h-2 bg-blue-500 rounded-full"></div>
                    <div>
                      <p className="font-medium text-gray-900 dark:text-white">
                        AI model performance optimized
                      </p>
                      <p className="text-sm text-gray-500 dark:text-gray-400">
                        Threat detection accuracy improved to 97.8%
                      </p>
                    </div>
                  </div>
                  <Badge variant="secondary">Info</Badge>
                </div>
              </Link>
            </div>
          </CardContent>
        </Card>
      </main>

      {/* Change Password Dialog */}
      <Dialog open={showChangePassword} onOpenChange={(open) => {
        if (!open) { setCpCurrentPassword(""); setCpNewPassword(""); setCpConfirmPassword(""); }
        setShowChangePassword(open);
      }}>
        <DialogContent className="max-w-md">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <Lock className="h-5 w-5 text-blue-500" />
              Change Password
            </DialogTitle>
            <DialogDescription>
              Enter your current password and choose a new one.
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-4 py-2">
            <div className="space-y-2">
              <Label>Current Password</Label>
              <div className="relative">
                <input
                  type={cpShowCurrent ? "text" : "password"}
                  className="flex h-10 w-full rounded-md border border-input bg-background px-3 py-2 text-sm ring-offset-background placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring pr-10"
                  placeholder="Your current password"
                  value={cpCurrentPassword}
                  onChange={(e) => setCpCurrentPassword(e.target.value)}
                />
                <button type="button" className="absolute right-3 top-2.5 text-gray-400 hover:text-gray-600"
                  onClick={() => setCpShowCurrent(!cpShowCurrent)}>
                  {cpShowCurrent ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
            </div>
            <div className="space-y-2">
              <Label>New Password</Label>
              <div className="relative">
                <input
                  type={cpShowNew ? "text" : "password"}
                  className="flex h-10 w-full rounded-md border border-input bg-background px-3 py-2 text-sm ring-offset-background placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring pr-10"
                  placeholder="Min. 8 characters"
                  value={cpNewPassword}
                  onChange={(e) => setCpNewPassword(e.target.value)}
                />
                <button type="button" className="absolute right-3 top-2.5 text-gray-400 hover:text-gray-600"
                  onClick={() => setCpShowNew(!cpShowNew)}>
                  {cpShowNew ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
            </div>
            <div className="space-y-2">
              <Label>Confirm New Password</Label>
              <input
                type="password"
                className="flex h-10 w-full rounded-md border border-input bg-background px-3 py-2 text-sm ring-offset-background placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                placeholder="Repeat new password"
                value={cpConfirmPassword}
                onChange={(e) => setCpConfirmPassword(e.target.value)}
              />
              {cpConfirmPassword && cpConfirmPassword !== cpNewPassword && (
                <p className="text-xs text-red-500">Passwords do not match</p>
              )}
            </div>
          </div>
          <div className="flex justify-end space-x-2">
            <Button variant="outline" onClick={() => setShowChangePassword(false)}>Cancel</Button>
            <Button
              onClick={() => changePasswordMutation.mutate()}
              disabled={
                !cpCurrentPassword ||
                cpNewPassword.length < 8 ||
                cpNewPassword !== cpConfirmPassword ||
                changePasswordMutation.isPending
              }
            >
              {changePasswordMutation.isPending ? "Saving..." : "Change Password"}
            </Button>
          </div>
        </DialogContent>
      </Dialog>
    </div>
  );
}
