import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { RoleGuard } from "@/components/RoleGuard";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Separator } from "@/components/ui/separator";
import SIEMNavigation from "@/components/SIEMNavigation";
import { copyText } from "@/lib/copyText";
import { 
  FileText, 
  Shield, 
  Users, 
  Brain, 
  Target, 
  Search, 
  Lock, 
  BarChart, 
  Code, 
  Download,
  ExternalLink,
  Copy,
  Check,
  Key,
  Globe,
  Database,
  Clock,
  Fingerprint,
  ClipboardCheck,
  AlertTriangle
} from "lucide-react";

interface APISection {
  id: string;
  title: string;
  description: string;
  icon: React.ComponentType<{ className?: string }>;
  color: string;
  endpoints: number;
  examples: number;
}

const apiSections: APISection[] = [
  {
    id: "authentication",
    title: "Authentication & Security",
    description: "Session management, MFA, and security controls",
    icon: Shield,
    color: "bg-red-100 text-red-600 dark:bg-red-900/20",
    endpoints: 8,
    examples: 12
  },
  {
    id: "user-management",
    title: "User Management",
    description: "User administration and tenant isolation",
    icon: Users,
    color: "bg-blue-100 text-blue-600 dark:bg-blue-900/20",
    endpoints: 15,
    examples: 18
  },
  {
    id: "ai-models",
    title: "AI Model Management",
    description: "AI models and Ori.co GPU hosting",
    icon: Brain,
    color: "bg-purple-100 text-purple-600 dark:bg-purple-900/20",
    endpoints: 12,
    examples: 15
  },
  {
    id: "threat-intelligence",
    title: "Threat Intelligence",
    description: "MISP, IOCs, and offense management",
    icon: Target,
    color: "bg-orange-100 text-orange-600 dark:bg-orange-900/20",
    endpoints: 18,
    examples: 22
  },
  {
    id: "log-ingestion",
    title: "Log Ingestion & AI Search",
    description: "Log collection and AI-powered analysis",
    icon: Search,
    color: "bg-green-100 text-green-600 dark:bg-green-900/20",
    endpoints: 10,
    examples: 16
  },
  {
    id: "system-security",
    title: "System Security & Lockdown",
    description: "Security controls and emergency procedures",
    icon: Lock,
    color: "bg-yellow-100 text-yellow-600 dark:bg-yellow-900/20",
    endpoints: 6,
    examples: 8
  },
  {
    id: "dashboards",
    title: "Dashboards & Visualization",
    description: "Custom dashboards and AI generation",
    icon: BarChart,
    color: "bg-cyan-100 text-cyan-600 dark:bg-cyan-900/20",
    endpoints: 14,
    examples: 20
  },
  {
    id: "apikeys",
    title: "API Key Management",
    description: "Scoped API keys with SHA-256 hashed storage",
    icon: Key,
    color: "bg-indigo-100 text-indigo-600 dark:bg-indigo-900/20",
    endpoints: 3,
    examples: 4
  },
  {
    id: "ipaccess",
    title: "IP Access Control",
    description: "IP allow/block lists with CIDR support",
    icon: Globe,
    color: "bg-teal-100 text-teal-600 dark:bg-teal-900/20",
    endpoints: 3,
    examples: 4
  },
  {
    id: "backup",
    title: "Backup & Export",
    description: "Cloud backups and JSON/CSV data export",
    icon: Database,
    color: "bg-emerald-100 text-emerald-600 dark:bg-emerald-900/20",
    endpoints: 5,
    examples: 6
  },
  {
    id: "retention",
    title: "Retention Policies",
    description: "Per-tenant data retention with compliance presets",
    icon: Clock,
    color: "bg-amber-100 text-amber-600 dark:bg-amber-900/20",
    endpoints: 4,
    examples: 5
  },
  {
    id: "mfa",
    title: "2FA / TOTP Authentication",
    description: "TOTP-based two-factor authentication with backup codes",
    icon: Fingerprint,
    color: "bg-rose-100 text-rose-600 dark:bg-rose-900/20",
    endpoints: 4,
    examples: 5
  },
  {
    id: "compliance",
    title: "Compliance Reporting",
    description: "SOC 2, HIPAA, PCI-DSS, NIST, ISO 27001 reports",
    icon: ClipboardCheck,
    color: "bg-sky-100 text-sky-600 dark:bg-sky-900/20",
    endpoints: 2,
    examples: 3
  }
];

const quickStartExamples = [
  {
    title: "Submit Security Logs",
    description: "Send logs from agents to ExSIEM",
    method: "POST",
    endpoint: "/api/agents/logs",
    code: `curl -X POST "https://your-exsiem.com/api/agents/logs" \\
  -H "Authorization: Bearer exs_your_api_key" \\
  -H "Content-Type: application/json" \\
  -d '[{
    "timestamp": "2025-01-15T12:00:00Z",
    "level": "ERROR",
    "message": "Failed login attempt",
    "source": "auth-service",
    "metadata": {
      "user": "admin",
      "source_ip": "192.168.1.100"
    }
  }]'`
  },
  {
    title: "AI Log Search",
    description: "Search logs with natural language",
    method: "POST", 
    endpoint: "/api/logs/ai-search",
    code: `curl -X POST "https://your-exsiem.com/api/logs/ai-search" \\
  -H "Cookie: sessionId=your_session_token" \\
  -H "Content-Type: application/json" \\
  -d '{
    "query": "Show failed login attempts from suspicious IPs",
    "timeRange": "24h",
    "maxResults": 100
  }'`
  },
  {
    title: "Create User",
    description: "Add new users to the platform",
    method: "POST",
    endpoint: "/api/users",
    code: `curl -X POST "https://your-exsiem.com/api/users" \\
  -H "Cookie: sessionId=your_session_token" \\
  -H "Content-Type: application/json" \\
  -d '{
    "email": "analyst@company.com",
    "firstName": "Jane",
    "lastName": "Analyst",
    "roleId": "role-uuid-here"
  }'`
  }
];

interface ApiDocsMeta {
  appVersion: string | null;
  specVersion: string | null;
  referenceVersion: string | null;
  inSync: boolean;
  spec: { path: string; bytes: number | null; modified: string | null };
  reference: { path: string; bytes: number | null; modified: string | null };
}

export default function APIDocumentation() {
  const [selectedSection, setSelectedSection] = useState<string>("overview");
  // Which build the artifacts below actually describe (B54-DOC-005). Build 54
  // served a spec stamped 2.1011.0 from an instance running 2.1062.0 and said
  // nothing about it, so an integrator could generate a client from a contract
  // fifty releases old without a single signal that it was stale.
  const { data: docsMeta } = useQuery<ApiDocsMeta>({ queryKey: ["/api/meta/api-docs"] });
  const [copiedCode, setCopiedCode] = useState<string | null>(null);

  const copyToClipboard = async (text: string, id: string) => {
    if (await copyText(text)) {
      setCopiedCode(id);
      setTimeout(() => setCopiedCode(null), 2000);
    }
  };

  // The server serves docs/ at /docs (see registerRoutes), so these open the
  // real bundled documentation and OpenAPI spec in a new tab.
  const handleDownloadDocs = () => {
    window.open('/docs/API_DOCUMENTATION.md', '_blank', 'noopener');
  };

  const handleViewOpenAPI = () => {
    window.open('/docs/openapi-spec.yaml', '_blank', 'noopener');
  };

  return (
    <RoleGuard minimum="analyst" fallback="page">
      <div className="min-h-screen bg-gray-50 dark:bg-gray-900">
        <SIEMNavigation
          title="API Documentation"
          icon={FileText}
          showBack={true}
          showRefresh={false}
        >
          <div className="flex items-center space-x-2">
            <Button
              variant="outline"
              size="sm"
              onClick={handleViewOpenAPI}
              className="flex items-center space-x-2"
              data-testid="view-openapi-spec"
            >
              <Code className="h-4 w-4" />
              <span>OpenAPI Spec</span>
              <ExternalLink className="h-3 w-3" />
            </Button>
            <Button
              variant="outline"
              size="sm"
              onClick={handleDownloadDocs}
              className="flex items-center space-x-2"
              data-testid="download-docs"
            >
              <Download className="h-4 w-4" />
              <span>Download Docs</span>
            </Button>
          </div>
        </SIEMNavigation>

        <main className="container mx-auto px-4 py-8">
          {docsMeta && (
            <div
              data-testid="api-docs-version-banner"
              className={`mb-6 rounded-lg border px-4 py-3 text-sm ${
                docsMeta.inSync
                  ? "border-gray-200 dark:border-gray-800 bg-white dark:bg-gray-900 text-gray-600 dark:text-gray-400"
                  : "border-amber-300 dark:border-amber-900 bg-amber-50 dark:bg-amber-950/40 text-amber-800 dark:text-amber-300"
              }`}
            >
              <div className="flex items-start gap-2">
                {!docsMeta.inSync && <AlertTriangle className="h-4 w-4 mt-0.5 shrink-0" />}
                <div>
                  {docsMeta.inSync ? (
                    <span>
                      The OpenAPI spec and downloadable reference below describe{" "}
                      <strong>v{docsMeta.specVersion}</strong> — the build running here.
                    </span>
                  ) : (
                    <span>
                      These published artifacts do <strong>not</strong> match the running build. This instance is{" "}
                      <strong>v{docsMeta.appVersion ?? "unknown"}</strong>, the OpenAPI spec declares{" "}
                      <strong>v{docsMeta.specVersion ?? "unknown"}</strong> and the Markdown reference declares{" "}
                      <strong>v{docsMeta.referenceVersion ?? "unknown"}</strong>. Generate clients from them with care —
                      regenerate the docs against this instance before relying on the contract.
                    </span>
                  )}
                  {docsMeta.spec.modified && (
                    <span className="block text-xs opacity-80 mt-1">
                      Spec generated {new Date(docsMeta.spec.modified).toLocaleString()}
                      {typeof docsMeta.spec.bytes === "number" ? ` · ${(docsMeta.spec.bytes / 1024).toFixed(0)} KB` : ""}
                    </span>
                  )}
                </div>
              </div>
            </div>
          )}
          <Tabs value={selectedSection} onValueChange={setSelectedSection}>
            <TabsList className="grid grid-cols-4 lg:grid-cols-7 xl:grid-cols-14 mb-8">
              <TabsTrigger value="overview">Overview</TabsTrigger>
              <TabsTrigger value="quickstart">Quick Start</TabsTrigger>
              <TabsTrigger value="authentication">Auth</TabsTrigger>
              <TabsTrigger value="users">Users</TabsTrigger>
              <TabsTrigger value="ai">AI Models</TabsTrigger>
              <TabsTrigger value="threats">Threats</TabsTrigger>
              <TabsTrigger value="logs">Logs</TabsTrigger>
              <TabsTrigger value="security">Security</TabsTrigger>
              <TabsTrigger value="apikeys">API Keys</TabsTrigger>
              <TabsTrigger value="ipaccess">IP Rules</TabsTrigger>
              <TabsTrigger value="backup">Backup</TabsTrigger>
              <TabsTrigger value="retention">Retention</TabsTrigger>
              <TabsTrigger value="mfa">2FA/TOTP</TabsTrigger>
              <TabsTrigger value="compliance">Compliance</TabsTrigger>
            </TabsList>

            <TabsContent value="overview">
              <div className="space-y-6">
                {/* Overview Header */}
                <Card>
                  <CardHeader>
                    <CardTitle className="flex items-center space-x-2">
                      <FileText className="h-6 w-6 text-blue-600" />
                      <span>ExSIEM API Documentation</span>
                    </CardTitle>
                    <CardDescription>
                      Comprehensive API documentation for ExSIEM - an open source cybersecurity threat intelligence platform designed for Managed Security Service Providers (MSSPs).
                    </CardDescription>
                  </CardHeader>
                  <CardContent>
                    <div className="grid md:grid-cols-3 gap-4">
                      <div className="text-center">
                        <div className="text-2xl font-bold text-blue-600">110+</div>
                        <div className="text-sm text-gray-600 dark:text-gray-400">API Endpoints</div>
                      </div>
                      <div className="text-center">
                        <div className="text-2xl font-bold text-green-600">111+</div>
                        <div className="text-sm text-gray-600 dark:text-gray-400">Code Examples</div>
                      </div>
                      <div className="text-center">
                        <div className="text-2xl font-bold text-purple-600">6</div>
                        <div className="text-sm text-gray-600 dark:text-gray-400">Languages</div>
                      </div>
                    </div>
                  </CardContent>
                </Card>

                {/* API Sections Grid */}
                <div className="grid md:grid-cols-2 lg:grid-cols-3 gap-4">
                  {apiSections.map((section) => (
                    <Card 
                      key={section.id}
                      className="cursor-pointer hover:shadow-lg transition-shadow duration-200"
                      onClick={() => setSelectedSection(section.id)}
                    >
                      <CardHeader className="pb-3">
                        <div className={`w-12 h-12 rounded-lg ${section.color} flex items-center justify-center mb-2`}>
                          <section.icon className="h-6 w-6" />
                        </div>
                        <CardTitle className="text-lg">{section.title}</CardTitle>
                      </CardHeader>
                      <CardContent className="pt-0">
                        <CardDescription className="text-sm mb-3">
                          {section.description}
                        </CardDescription>
                        <div className="flex items-center justify-between text-xs">
                          <Badge variant="outline">{section.endpoints} endpoints</Badge>
                          <Badge variant="outline">{section.examples} examples</Badge>
                        </div>
                      </CardContent>
                    </Card>
                  ))}
                </div>

                {/* Key Features */}
                <Card>
                  <CardHeader>
                    <CardTitle>Key Features</CardTitle>
                    <CardDescription>
                      ExSIEM provides enterprise-grade cybersecurity capabilities through RESTful APIs
                    </CardDescription>
                  </CardHeader>
                  <CardContent>
                    <div className="grid md:grid-cols-2 gap-4">
                      <div className="space-y-3">
                        <div className="flex items-center space-x-2">
                          <Shield className="h-4 w-4 text-blue-600" />
                          <span className="font-medium">Multi-tenant Architecture</span>
                        </div>
                        <div className="flex items-center space-x-2">
                          <Brain className="h-4 w-4 text-purple-600" />
                          <span className="font-medium">AI-Powered Threat Detection</span>
                        </div>
                        <div className="flex items-center space-x-2">
                          <Target className="h-4 w-4 text-orange-600" />
                          <span className="font-medium">MISP Integration</span>
                        </div>
                        <div className="flex items-center space-x-2">
                          <Search className="h-4 w-4 text-green-600" />
                          <span className="font-medium">Real-time Log Processing</span>
                        </div>
                      </div>
                      <div className="space-y-3">
                        <div className="flex items-center space-x-2">
                          <Lock className="h-4 w-4 text-yellow-600" />
                          <span className="font-medium">System Security Controls</span>
                        </div>
                        <div className="flex items-center space-x-2">
                          <BarChart className="h-4 w-4 text-cyan-600" />
                          <span className="font-medium">Custom Dashboards</span>
                        </div>
                        <div className="flex items-center space-x-2">
                          <Users className="h-4 w-4 text-blue-600" />
                          <span className="font-medium">Role-based Access Control</span>
                        </div>
                        <div className="flex items-center space-x-2">
                          <Code className="h-4 w-4 text-gray-600" />
                          <span className="font-medium">OpenAPI 3.1 Specification</span>
                        </div>
                      </div>
                    </div>
                  </CardContent>
                </Card>
              </div>
            </TabsContent>

            <TabsContent value="quickstart">
              <div className="space-y-6">
                <Card>
                  <CardHeader>
                    <CardTitle>Quick Start Guide</CardTitle>
                    <CardDescription>
                      Get started with ExSIEM APIs in minutes
                    </CardDescription>
                  </CardHeader>
                  <CardContent>
                    <div className="space-y-4">
                      <div>
                        <h4 className="font-medium mb-2">1. Authentication</h4>
                        <p className="text-sm text-gray-600 dark:text-gray-400 mb-2">
                          ExSIEM uses two authentication methods:
                        </p>
                        <ul className="text-sm text-gray-600 dark:text-gray-400 space-y-1 ml-4">
                          <li>• <strong>Session Authentication:</strong> For web interface and admin operations</li>
                          <li>• <strong>API Key Authentication:</strong> For agent log submission (Bearer token)</li>
                        </ul>
                      </div>
                    
                      <Separator />
                    
                      <div>
                        <h4 className="font-medium mb-2">2. Base Configuration</h4>
                        <div className="bg-gray-100 dark:bg-gray-800 rounded-lg p-4">
                          <pre className="text-sm">
  {`# Environment Variables
  EXSIEM_BASE_URL="https://your-exsiem-instance.com"
  EXSIEM_API_KEY="exs_your_api_key_here"  # For agent operations
  EXSIEM_SESSION_TOKEN="your_session_token"  # For admin operations`}
                          </pre>
                        </div>
                      </div>
                    </div>
                  </CardContent>
                </Card>

                {/* Quick Start Examples */}
                <div className="space-y-4">
                  <h3 className="text-xl font-bold">Common API Examples</h3>
                  {quickStartExamples.map((example, index) => (
                    <Card key={index}>
                      <CardHeader>
                        <div className="flex items-center justify-between">
                          <CardTitle className="text-lg">{example.title}</CardTitle>
                          <div className="flex items-center space-x-2">
                            <Badge variant="outline">{example.method}</Badge>
                            <Button
                              variant="ghost"
                              size="sm"
                              onClick={() => copyToClipboard(example.code, `example-${index}`)}
                              className="flex items-center space-x-1"
                            >
                              {copiedCode === `example-${index}` ? (
                                <Check className="h-4 w-4 text-green-600" />
                              ) : (
                                <Copy className="h-4 w-4" />
                              )}
                            </Button>
                          </div>
                        </div>
                        <CardDescription>{example.description}</CardDescription>
                      </CardHeader>
                      <CardContent>
                        <div className="bg-gray-900 rounded-lg p-4 overflow-x-auto">
                          <pre className="text-sm text-gray-100">
                            <code>{example.code}</code>
                          </pre>
                        </div>
                      </CardContent>
                    </Card>
                  ))}
                </div>
              </div>
            </TabsContent>

            <TabsContent value="authentication">
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center space-x-2">
                    <Shield className="h-5 w-5" />
                    <span>Authentication & Security APIs</span>
                  </CardTitle>
                  <CardDescription>
                    Session management, MFA configuration, and security controls
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  <div className="space-y-4">
                    <div className="grid md:grid-cols-2 gap-4">
                      <div>
                        <h4 className="font-medium mb-2">Key Endpoints</h4>
                        <ul className="text-sm space-y-1">
                          <li>• <code>GET /api/auth/user</code> - Get current user</li>
                          <li>• <code>POST /api/auth/mfa/setup</code> - Setup MFA</li>
                          <li>• <code>POST /api/auth/mfa/verify</code> - Verify MFA</li>
                          <li>• <code>POST /api/auth/logout</code> - User logout</li>
                        </ul>
                      </div>
                      <div>
                        <h4 className="font-medium mb-2">Features</h4>
                        <ul className="text-sm space-y-1">
                          <li>• Session-based authentication</li>
                          <li>• Multi-factor authentication</li>
                          <li>• Rate limiting protection</li>
                          <li>• Enterprise MFA integration</li>
                        </ul>
                      </div>
                    </div>
                  
                    <Button 
                      variant="outline" 
                      className="w-full"
                      onClick={() => window.open('/docs/AUTHENTICATION_GUIDE.md', '_blank')}
                    >
                      <ExternalLink className="h-4 w-4 mr-2" />
                      View Complete Authentication Guide
                    </Button>
                  </div>
                </CardContent>
              </Card>
            </TabsContent>

            <TabsContent value="users">
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center space-x-2">
                    <Users className="h-5 w-5" />
                    <span>User Management & Tenant Isolation</span>
                  </CardTitle>
                  <CardDescription>
                    User administration, role management, and multi-tenant architecture
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  <div className="space-y-4">
                    <div className="grid md:grid-cols-2 gap-4">
                      <div>
                        <h4 className="font-medium mb-2">Key Endpoints</h4>
                        <ul className="text-sm space-y-1">
                          <li>• <code>GET /api/users</code> - List all users</li>
                          <li>• <code>POST /api/users</code> - Create user</li>
                          <li>• <code>PATCH /api/users/{'{id}'}</code> - Update user</li>
                          <li>• <code>DELETE /api/users/{'{id}'}</code> - Delete user</li>
                        </ul>
                      </div>
                      <div>
                        <h4 className="font-medium mb-2">Features</h4>
                        <ul className="text-sm space-y-1">
                          <li>• Complete tenant isolation</li>
                          <li>• Role-based access control</li>
                          <li>• Admin self-deletion controls</li>
                          <li>• Security audit logging</li>
                        </ul>
                      </div>
                    </div>
                  
                    <Button 
                      variant="outline" 
                      className="w-full"
                      onClick={() => window.open('/docs/USER_MANAGEMENT_GUIDE.md', '_blank')}
                    >
                      <ExternalLink className="h-4 w-4 mr-2" />
                      View Complete User Management Guide
                    </Button>
                  </div>
                </CardContent>
              </Card>
            </TabsContent>

            <TabsContent value="ai">
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center space-x-2">
                    <Brain className="h-5 w-5" />
                    <span>AI Model Management & GPU Hosting</span>
                  </CardTitle>
                  <CardDescription>
                    BYOA (Bring Your Own AI) architecture with 13+ model types and Ori.co integration
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  <div className="space-y-4">
                    <div className="grid md:grid-cols-2 gap-4">
                      <div>
                        <h4 className="font-medium mb-2">Key Endpoints</h4>
                        <ul className="text-sm space-y-1">
                          <li>• <code>GET /api/ai-models</code> - List AI models</li>
                          <li>• <code>POST /api/ai-models</code> - Configure model</li>
                          <li>• <code>POST /api/ai-models/{'{id}'}/test</code> - Test model</li>
                          <li>• <code>GET /api/ori/instances</code> - GPU instances</li>
                        </ul>
                      </div>
                      <div>
                        <h4 className="font-medium mb-2">Supported Providers</h4>
                        <ul className="text-sm space-y-1">
                          <li>• OpenAI, Anthropic, Google</li>
                          <li>• Ori.co GPU hosting</li>
                          <li>• Self-hosted models</li>
                          <li>• Custom API endpoints</li>
                        </ul>
                      </div>
                    </div>
                  
                    <Button 
                      variant="outline" 
                      className="w-full"
                      onClick={() => window.open('/docs/AI_MODEL_GUIDE.md', '_blank')}
                    >
                      <ExternalLink className="h-4 w-4 mr-2" />
                      View Complete AI Model Guide
                    </Button>
                  </div>
                </CardContent>
              </Card>
            </TabsContent>

            <TabsContent value="threats">
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center space-x-2">
                    <Target className="h-5 w-5" />
                    <span>Threat Intelligence APIs</span>
                  </CardTitle>
                  <CardDescription>
                    MISP integration, IOC management, and offense tracking
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  <div className="space-y-4">
                    <div className="grid md:grid-cols-2 gap-4">
                      <div>
                        <h4 className="font-medium mb-2">Key Endpoints</h4>
                        <ul className="text-sm space-y-1">
                          <li>• <code>GET /api/iocs</code> - List IOCs</li>
                          <li>• <code>POST /api/iocs</code> - Create IOC</li>
                          <li>• <code>GET /api/offenses</code> - List offenses</li>
                          <li>• <code>POST /api/misp-configs</code> - MISP setup</li>
                        </ul>
                      </div>
                      <div>
                        <h4 className="font-medium mb-2">Features</h4>
                        <ul className="text-sm space-y-1">
                          <li>• MISP integration & sync</li>
                          <li>• IOC correlation engine</li>
                          <li>• Offense management</li>
                          <li>• AI threat summaries</li>
                        </ul>
                      </div>
                    </div>
                  
                    <Button 
                      variant="outline" 
                      className="w-full"
                      onClick={() => window.open('/docs/THREAT_INTELLIGENCE_GUIDE.md', '_blank')}
                    >
                      <ExternalLink className="h-4 w-4 mr-2" />
                      View Complete Threat Intelligence Guide
                    </Button>
                  </div>
                </CardContent>
              </Card>
            </TabsContent>

            <TabsContent value="logs">
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center space-x-2">
                    <Search className="h-5 w-5" />
                    <span>Log Ingestion & AI Search</span>
                  </CardTitle>
                  <CardDescription>
                    Agent-based log collection and AI-powered analysis
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  <div className="space-y-4">
                    <div className="grid md:grid-cols-2 gap-4">
                      <div>
                        <h4 className="font-medium mb-2">Key Endpoints</h4>
                        <ul className="text-sm space-y-1">
                          <li>• <code>POST /api/agents/logs</code> - Submit logs</li>
                          <li>• <code>POST /api/logs/ai-search</code> - AI search</li>
                          <li>• <code>GET /api/agents</code> - List agents</li>
                          <li>• <code>POST /api/agents</code> - Create agent</li>
                        </ul>
                      </div>
                      <div>
                        <h4 className="font-medium mb-2">Features</h4>
                        <ul className="text-sm space-y-1">
                          <li>• Multi-LLM processing pipeline</li>
                          <li>• Natural language search</li>
                          <li>• Real-time log analysis</li>
                          <li>• Agent management</li>
                        </ul>
                      </div>
                    </div>
                  
                    <Button 
                      variant="outline" 
                      className="w-full"
                      onClick={() => window.open('/docs/LOG_INGESTION_GUIDE.md', '_blank')}
                    >
                      <ExternalLink className="h-4 w-4 mr-2" />
                      View Complete Log Ingestion Guide
                    </Button>
                  </div>
                </CardContent>
              </Card>
            </TabsContent>

            <TabsContent value="security">
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center space-x-2">
                    <Lock className="h-5 w-5" />
                    <span>System Security & Lockdown</span>
                  </CardTitle>
                  <CardDescription>
                    Enterprise security controls and emergency procedures
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  <div className="space-y-4">
                    <div className="grid md:grid-cols-2 gap-4">
                      <div>
                        <h4 className="font-medium mb-2">Key Endpoints</h4>
                        <ul className="text-sm space-y-1">
                          <li>• <code>GET /api/system-security</code> - Security status</li>
                          <li>• <code>POST /api/system-security/lockdown</code> - Enable lockdown</li>
                          <li>• <code>POST /api/system-security/unlock</code> - Disable lockdown</li>
                          <li>• <code>GET /api/audit-logs</code> - Audit logs</li>
                        </ul>
                      </div>
                      <div>
                        <h4 className="font-medium mb-2">Features</h4>
                        <ul className="text-sm space-y-1">
                          <li>• System lockdown controls</li>
                          <li>• Emergency procedures</li>
                          <li>• Admin self-deletion</li>
                          <li>• Comprehensive audit trails</li>
                        </ul>
                      </div>
                    </div>
                  
                    <Button 
                      variant="outline" 
                      className="w-full"
                      onClick={() => window.open('/docs/SYSTEM_SECURITY_LOCKDOWN_GUIDE.md', '_blank')}
                    >
                      <ExternalLink className="h-4 w-4 mr-2" />
                      View Complete Security & Lockdown Guide
                    </Button>
                  </div>
                </CardContent>
              </Card>
            </TabsContent>

            <TabsContent value="apikeys">
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center space-x-2">
                    <Key className="h-5 w-5" />
                    <span>API Key Management</span>
                  </CardTitle>
                  <CardDescription>
                    Scoped API keys with SHA-256 hashed storage and expiration support
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  <div className="space-y-4">
                    <div className="grid md:grid-cols-2 gap-4">
                      <div>
                        <h4 className="font-medium mb-2">Key Endpoints</h4>
                        <ul className="text-sm space-y-1">
                          <li>• <code>GET /api/api-keys</code> - List all API keys for current user</li>
                          <li>• <code>POST /api/api-keys</code> - Create new API key (body: name, permissions[], expiresAt?)</li>
                          <li>• <code>DELETE /api/api-keys/:id</code> - Revoke an API key</li>
                        </ul>
                      </div>
                      <div>
                        <h4 className="font-medium mb-2">Features</h4>
                        <ul className="text-sm space-y-1">
                          <li>• SHA-256 hashed key storage</li>
                          <li>• Scoped permissions per key</li>
                          <li>• Key prefix display (exs_...)</li>
                          <li>• Optional expiration support</li>
                        </ul>
                      </div>
                    </div>
                  </div>
                </CardContent>
              </Card>
            </TabsContent>

            <TabsContent value="ipaccess">
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center space-x-2">
                    <Globe className="h-5 w-5" />
                    <span>IP Access Control</span>
                  </CardTitle>
                  <CardDescription>
                    IP allow/block lists with CIDR range support and tenant isolation
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  <div className="space-y-4">
                    <div className="grid md:grid-cols-2 gap-4">
                      <div>
                        <h4 className="font-medium mb-2">Key Endpoints</h4>
                        <ul className="text-sm space-y-1">
                          <li>• <code>GET /api/ip-access-rules</code> - List IP rules</li>
                          <li>• <code>POST /api/ip-access-rules</code> - Create rule (body: ipAddress, ruleType: allow|block, description?)</li>
                          <li>• <code>DELETE /api/ip-access-rules/:id</code> - Delete rule</li>
                        </ul>
                      </div>
                      <div>
                        <h4 className="font-medium mb-2">Features</h4>
                        <ul className="text-sm space-y-1">
                          <li>• CIDR range support</li>
                          <li>• Allow/block lists</li>
                          <li>• Tenant isolation</li>
                          <li>• Per-rule descriptions</li>
                        </ul>
                      </div>
                    </div>
                  </div>
                </CardContent>
              </Card>
            </TabsContent>

            <TabsContent value="backup">
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center space-x-2">
                    <Database className="h-5 w-5" />
                    <span>Backup & Export</span>
                  </CardTitle>
                  <CardDescription>
                    Cloud backup to Cloud Object Storage with JSON/CSV export and tenant-scoped data
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  <div className="space-y-4">
                    <div className="grid md:grid-cols-2 gap-4">
                      <div>
                        <h4 className="font-medium mb-2">Key Endpoints</h4>
                        <ul className="text-sm space-y-1">
                          <li>• <code>POST /api/backups</code> - Create full backup</li>
                          <li>• <code>GET /api/backups</code> - List backups</li>
                          <li>• <code>GET /api/backups/:id/download</code> - Download backup</li>
                          <li>• <code>GET /api/exports/:tableName</code> - Export table (query: format=json|csv)</li>
                          <li>• <code>GET /api/storage-info</code> - Get storage info</li>
                        </ul>
                      </div>
                      <div>
                        <h4 className="font-medium mb-2">Features</h4>
                        <ul className="text-sm space-y-1">
                          <li>• Cloud backup to Cloud Object Storage</li>
                          <li>• JSON/CSV export formats</li>
                          <li>• Tenant-scoped backups</li>
                          <li>• Downloadable backup archives</li>
                        </ul>
                      </div>
                    </div>
                  </div>
                </CardContent>
              </Card>
            </TabsContent>

            <TabsContent value="retention">
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center space-x-2">
                    <Clock className="h-5 w-5" />
                    <span>Retention Policies</span>
                  </CardTitle>
                  <CardDescription>
                    Per-tenant data retention with compliance presets for SOC2, HIPAA, and PCI-DSS
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  <div className="space-y-4">
                    <div className="grid md:grid-cols-2 gap-4">
                      <div>
                        <h4 className="font-medium mb-2">Key Endpoints</h4>
                        <ul className="text-sm space-y-1">
                          <li>• <code>GET /api/retention-policies</code> - List policies</li>
                          <li>• <code>POST /api/retention-policies</code> - Create policy</li>
                          <li>• <code>PATCH /api/retention-policies/:id</code> - Update policy</li>
                          <li>• <code>DELETE /api/retention-policies/:id</code> - Delete policy</li>
                        </ul>
                      </div>
                      <div>
                        <h4 className="font-medium mb-2">Features</h4>
                        <ul className="text-sm space-y-1">
                          <li>• Per-tenant retention rules</li>
                          <li>• SOC2 preset (365 days)</li>
                          <li>• HIPAA preset (2190 days)</li>
                          <li>• PCI-DSS preset (365 days)</li>
                        </ul>
                      </div>
                    </div>
                  </div>
                </CardContent>
              </Card>
            </TabsContent>

            <TabsContent value="mfa">
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center space-x-2">
                    <Fingerprint className="h-5 w-5" />
                    <span>2FA / TOTP Authentication</span>
                  </CardTitle>
                  <CardDescription>
                    TOTP-based two-factor authentication with QR code generation and backup codes
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  <div className="space-y-4">
                    <div className="grid md:grid-cols-2 gap-4">
                      <div>
                        <h4 className="font-medium mb-2">Key Endpoints</h4>
                        <ul className="text-sm space-y-1">
                          <li>• <code>POST /api/auth/mfa/totp/setup</code> - Generate TOTP secret and QR code</li>
                          <li>• <code>POST /api/auth/mfa/totp/verify</code> - Verify TOTP code and enable 2FA</li>
                          <li>• <code>POST /api/auth/mfa/totp/validate</code> - Validate TOTP during login</li>
                          <li>• <code>GET /api/auth/mfa/backup-codes</code> - Get backup codes</li>
                        </ul>
                      </div>
                      <div>
                        <h4 className="font-medium mb-2">Features</h4>
                        <ul className="text-sm space-y-1">
                          <li>• QR code generation</li>
                          <li>• TOTP verification</li>
                          <li>• Backup recovery codes</li>
                          <li>• OTPAuth library integration</li>
                        </ul>
                      </div>
                    </div>
                  </div>
                </CardContent>
              </Card>
            </TabsContent>

            <TabsContent value="compliance">
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center space-x-2">
                    <ClipboardCheck className="h-5 w-5" />
                    <span>Compliance Reporting</span>
                  </CardTitle>
                  <CardDescription>
                    Automated compliance reports for SOC 2, HIPAA, PCI-DSS, NIST, and ISO 27001 frameworks
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  <div className="space-y-4">
                    <div className="grid md:grid-cols-2 gap-4">
                      <div>
                        <h4 className="font-medium mb-2">Key Endpoints</h4>
                        <ul className="text-sm space-y-1">
                          <li>• <code>GET /api/compliance/frameworks</code> - List frameworks</li>
                          <li>• <code>POST /api/compliance/reports/generate</code> - Generate compliance report (body: frameworkId)</li>
                        </ul>
                      </div>
                      <div>
                        <h4 className="font-medium mb-2">Features</h4>
                        <ul className="text-sm space-y-1">
                          <li>• SOC 2, HIPAA, PCI-DSS templates</li>
                          <li>• NIST, ISO 27001 templates</li>
                          <li>• Automated compliance scoring</li>
                          <li>• Framework-specific report generation</li>
                        </ul>
                      </div>
                    </div>
                  </div>
                </CardContent>
              </Card>
            </TabsContent>
          </Tabs>
        </main>
      </div>
    </RoleGuard>
  );
}