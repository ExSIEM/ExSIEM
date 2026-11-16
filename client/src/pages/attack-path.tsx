import { useState } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { useToast } from "@/hooks/use-toast";
import { apiJson, apiRequest } from "@/lib/queryClient";
import { EmbeddableHeader } from "@/components/layout/Embeddable";
import AttackPathGraph from "@/components/AttackPathGraph";
import { SoarActionsPanel } from "@/components/SoarActionsPanel";
import { 
  GitBranch, 
  AlertTriangle,
  Server,
  User,
  Globe,
  Key,
  FileCode,
  Database,
  Loader2,
  Eye,
  Plus,
  Clock,
  Shield
} from "lucide-react";

interface AttackPath {
  id: string;
  offenseId: string;
  name: string;
  description: string;
  attackType: string;
  severity: string;
  confidence: number;
  startTime: string;
  endTime: string;
  isActive: boolean;
  totalNodes: number;
  totalEdges: number;
  affectedAssets: string[];
  killChainPhases: string[];
  generatedBy: string;
  createdAt: string;
  nodes?: AttackPathNode[];
  edges?: AttackPathEdge[];
}

interface AttackPathNode {
  id: string;
  nodeType: string;
  nodeLabel: string;
  ipAddress: string;
  hostname: string;
  username: string;
  isCompromised: boolean;
  riskScore: number;
  mitreTechniques: string[];
  positionX: number;
  positionY: number;
}

interface AttackPathEdge {
  id: string;
  sourceNodeId: string;
  targetNodeId: string;
  edgeType: string;
  edgeLabel: string;
  technique: string;
  tactic: string;
  confidence: number;
}

interface Offense {
  id: string;
  title: string;
  severity: string;
}

/** Estate-wide totals from GET /api/attack-paths/stats, counted in SQL.
 *  Mirrors the server's AttackPathStats. `returnedByList` is how many rows the
 *  list endpoint will actually hand back, so the panel can say "showing N of M"
 *  instead of quietly presenting a capped slice as everything. */
interface AttackPathStats {
  total: number;
  highSeverity: number;
  affectedNodes: number;
  activeThreats: number;
  returnedByList: number;
}

const attackTypes = [
  { value: "lateral_movement", label: "Lateral Movement" },
  { value: "privilege_escalation", label: "Privilege Escalation" },
  { value: "data_exfiltration", label: "Data Exfiltration" },
  { value: "ransomware", label: "Ransomware" },
  { value: "apt", label: "Advanced Persistent Threat" },
];

const nodeTypeIcons: Record<string, any> = {
  host: Server,
  user: User,
  network: Globe,
  credential: Key,
  file: FileCode,
  service: Database,
  process: FileCode,
};

// MITRE ATT&CK tactics in kill-chain order. The server persists killChainPhases as
// these exact title-cased MITRE tactic names (server/causalityEngine.ts CATEGORY_TO_TACTIC),
// so the panel must display and compare against them — the old Lockheed list
// (Weaponization/Delivery/Installation) + lowercase/underscore transform never matched,
// leaving the coverage panel permanently empty.
const killChainPhases = [
  "Reconnaissance",
  "Initial Access",
  "Execution",
  "Persistence",
  "Privilege Escalation",
  "Defense Evasion",
  "Credential Access",
  "Discovery",
  "Lateral Movement",
  "Collection",
  "Command and Control",
  "Exfiltration",
  "Impact",
];

export default function AttackPathPage({ embedded = false }: { embedded?: boolean }) {
  const [selectedOffense, setSelectedOffense] = useState<string>("");
  const [selectedPath, setSelectedPath] = useState<AttackPath | null>(null);
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const { data: offenses = [] } = useQuery<Offense[]>({
    queryKey: ["/api/offenses"],
  });

  const { data: attackPathsData = [], isLoading, isError: attackPathsError } = useQuery<AttackPath[]>({
    queryKey: ["/api/attack-paths", selectedOffense],
    queryFn: async () => {
      const url = selectedOffense && selectedOffense !== "all"
        ? `/api/attack-paths?offenseId=${selectedOffense}`
        : "/api/attack-paths";
      // apiRequest throws on HTTP 4xx/5xx. A raw fetch does not, and a real
      // server error was once coerced to [] and rendered as the "No attack
      // paths" empty state, so isError could never fire.
      const res = await apiRequest(url, "GET");
      const data = await res.json();
      return Array.isArray(data) ? data : [];
    },
    refetchInterval: 60000,  // Check for new attack chains every 60s
  });
  const attackPaths = Array.isArray(attackPathsData) ? attackPathsData : [];

  // The four cards below are estate-wide totals and must NOT be folded over
  // `attackPaths` — that array is capped at 500 (200 when filtered by offense),
  // so every card would top out at the cap and "Affected Nodes" would be a sum
  // over an arbitrary most-recent slice. Counted in SQL server-side instead.
  const { data: stats } = useQuery<AttackPathStats>({
    queryKey: ["/api/attack-paths/stats", selectedOffense],
    queryFn: async () => {
      const url = selectedOffense && selectedOffense !== "all"
        ? `/api/attack-paths/stats?offenseId=${selectedOffense}`
        : "/api/attack-paths/stats";
      const res = await apiRequest(url, "GET");
      return res.json();
    },
    refetchInterval: 60000,
  });

  // Causality engine — discover attack chains
  const analyzeMutation = useMutation({
    mutationFn: async () => {
      return apiJson("/api/causality/analyze", "POST");
    },
    onSuccess: (data: any) => {
      queryClient.invalidateQueries({ queryKey: ["/api/attack-paths"] });
      // A distinct query key ("/api/attack-paths/stats") — TanStack Query
      // matches invalidateQueries by array-element equality, not URL prefix,
      // so the summary cards above need their own invalidation or they sit
      // stale next to the toast and the freshly-updated list below.
      void queryClient.invalidateQueries({ queryKey: ["/api/attack-paths/stats"] });
      toast({
        title: "Causality Analysis Complete",
        description: `Discovered ${data.chainsDiscovered || 0} attack chains from ${data.totalEvents || 0} events`,
      });
    },
    onError: (error: any) => {
      toast({ title: "Analysis Failed", description: error?.message || 'Operation failed', variant: "destructive" });
    },
  });

  const { data: pathDetails } = useQuery<AttackPath>({
    queryKey: ["/api/attack-paths", selectedPath?.id],
    queryFn: async () => {
      const res = await apiRequest(`/api/attack-paths/${selectedPath?.id}`, "GET");
      return res.json();
    },
    enabled: !!selectedPath?.id,
  });

  // The header renders the FRESHEST copy of the selected path: `selectedPath` is
  // the list card that was clicked — a snapshot — while the detail query above is
  // refetched after Causality Analysis. It used to be read only for its nodes.
  const shownPath = selectedPath ? (pathDetails?.id === selectedPath.id ? { ...selectedPath, ...pathDetails } : selectedPath) : null;

  const getSeverityColor = (severity: string) => {
    switch (severity) {
      case "critical": return "bg-red-100 text-red-800 dark:bg-red-900/20 dark:text-red-300";
      case "high": return "bg-orange-100 text-orange-800 dark:bg-orange-900/20 dark:text-orange-300";
      case "medium": return "bg-yellow-100 text-yellow-800 dark:bg-yellow-900/20 dark:text-yellow-300";
      case "low": return "bg-green-100 text-green-800 dark:bg-green-900/20 dark:text-green-300";
      default: return "bg-muted text-muted-foreground";
    }
  };

  const getNodeIcon = (nodeType: string) => {
    const Icon = nodeTypeIcons[nodeType] || Server;
    return Icon;
  };

  const [selectedNode, setSelectedNode] = useState<AttackPathNode | null>(null);

  const handleNodeClick = (node: AttackPathNode) => {
    setSelectedNode(node);
  };

  const renderAttackGraph = () => {
    if (!pathDetails?.nodes || !pathDetails?.edges) {
      return (
        <div className="flex items-center justify-center h-96 bg-muted rounded-lg">
          <p className="text-muted-foreground">No attack path data available</p>
        </div>
      );
    }

    return (
      <div className="space-y-4">
        <AttackPathGraph 
          nodes={pathDetails.nodes} 
          edges={pathDetails.edges}
          onNodeClick={handleNodeClick}
        />
        
        {selectedNode && (
          <Card className="border-blue-200 bg-blue-50 dark:bg-blue-900/20 dark:border-blue-800">
            <CardHeader className="pb-2">
              <CardTitle className="text-lg flex items-center gap-2">
                <Server className="h-5 w-5" />
                Node Details: {selectedNode.nodeLabel}
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-sm">
                <div>
                  <p className="text-muted-foreground">Type</p>
                  <p className="font-medium capitalize">{selectedNode.nodeType}</p>
                </div>
                <div>
                  <p className="text-muted-foreground">IP Address</p>
                  <p className="font-medium">{selectedNode.ipAddress || "N/A"}</p>
                </div>
                <div>
                  <p className="text-muted-foreground">Hostname</p>
                  <p className="font-medium">{selectedNode.hostname || "N/A"}</p>
                </div>
                <div>
                  <p className="text-muted-foreground">Risk Score</p>
                  <Badge className={
                    selectedNode.riskScore > 70 ? "bg-red-500" : 
                    selectedNode.riskScore > 40 ? "bg-yellow-500" : "bg-green-500"
                  }>
                    {selectedNode.riskScore}%
                  </Badge>
                </div>
              </div>
              {selectedNode.mitreTechniques && selectedNode.mitreTechniques.length > 0 && (
                <div className="mt-3">
                  <p className="text-muted-foreground text-sm mb-1">MITRE Techniques</p>
                  <div className="flex flex-wrap gap-1">
                    {selectedNode.mitreTechniques.map((tech, idx) => (
                      <Badge key={tech ?? idx} variant="outline">{tech}</Badge>
                    ))}
                  </div>
                </div>
              )}
              {/* Contain this node without leaving the graph. Block IP and Isolate
                  Host start from the node's own address; the action is attributed
                  to the offense whose path this is, so it lands in its history. */}
              <div className="mt-4" data-testid="attack-path-node-actions">
                <SoarActionsPanel
                  offenseId={selectedOffense || undefined}
                  sourceIp={selectedNode.ipAddress || selectedNode.hostname || null}
                />
              </div>
            </CardContent>
          </Card>
        )}
      </div>
    );
  };

  return (
    <RoleGuard minimum="analyst" fallback="page">
      <div>
        <EmbeddableHeader embedded={embedded} 
          title="Attack Path Visualization" 
          icon={GitBranch}
          backTo="/"
        />

        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
          <div className="flex items-center justify-between mb-6">
            <div>
              {!embedded && <h2 className="text-2xl font-bold">Attack Path Analysis</h2>}
              <p className="text-muted-foreground">Visualize attack progression and lateral movement within your network</p>
            </div>
            <div className="flex items-center gap-4">
              <Select value={selectedOffense} onValueChange={setSelectedOffense}>
                <SelectTrigger className="w-64">
                  <SelectValue placeholder="Filter by offense" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All Offenses</SelectItem>
                  {offenses.map((offense) => (
                    <SelectItem key={offense.id} value={offense.id}>
                      {offense.title}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-4 gap-4 mb-6">
            <Card>
              <CardContent className="p-4">
                <div className="flex items-center gap-2">
                  <GitBranch className="h-5 w-5 text-blue-600" />
                  <div>
                    <p className="text-2xl font-bold">{stats?.total ?? "—"}</p>
                    <p className="text-sm text-muted-foreground">Attack Paths</p>
                  </div>
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="p-4">
                <div className="flex items-center gap-2">
                  <AlertTriangle className="h-5 w-5 text-red-600" />
                  <div>
                    <p className="text-2xl font-bold">
                      {stats?.highSeverity ?? "—"}
                    </p>
                    <p className="text-sm text-muted-foreground">High Severity</p>
                  </div>
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="p-4">
                <div className="flex items-center gap-2">
                  <Server className="h-5 w-5 text-orange-600" />
                  <div>
                    <p className="text-2xl font-bold">
                      {stats?.affectedNodes ?? "—"}
                    </p>
                    <p className="text-sm text-muted-foreground">Affected Nodes</p>
                  </div>
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="p-4">
                <div className="flex items-center gap-2">
                  <Shield className="h-5 w-5 text-green-600" />
                  <div>
                    <p className="text-2xl font-bold">
                      {stats?.activeThreats ?? "—"}
                    </p>
                    <p className="text-sm text-muted-foreground">Active Threats</p>
                  </div>
                </div>
              </CardContent>
            </Card>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            <div className="lg:col-span-1 space-y-4">
              <Card>
                <CardHeader>
                  <div className="flex items-center justify-between">
                    <div>
                      <CardTitle>Attack Paths</CardTitle>
                      <CardDescription>
                        {/* The list is capped server-side. Saying so beats showing a
                            slice as if it were the whole set. */}
                        {stats && stats.total > attackPaths.length
                          ? `Showing ${attackPaths.length} most recent of ${stats.total}`
                          : "Select a path to visualize"}
                      </CardDescription>
                    </div>
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => analyzeMutation.mutate()}
                      disabled={analyzeMutation.isPending}
                    >
                      {analyzeMutation.isPending ? (
                        <><Loader2 className="h-4 w-4 animate-spin mr-1" /> Analyzing...</>
                      ) : (
                        <><GitBranch className="h-4 w-4 mr-1" /> Discover Chains</>
                      )}
                    </Button>
                  </div>
                </CardHeader>
                <CardContent>
                  {attackPathsError ? (
                    <div className="flex items-center justify-center py-8 text-red-500">
                      <AlertTriangle className="h-6 w-6 mr-2" />
                      Failed to load attack paths.
                    </div>
                  ) : isLoading ? (
                    <div className="flex items-center justify-center py-8">
                      <Loader2 className="h-6 w-6 animate-spin" />
                    </div>
                  ) : attackPaths.length === 0 ? (
                    <div className="text-center py-8 text-muted-foreground">
                      <GitBranch className="h-8 w-8 mx-auto mb-2 opacity-50" />
                      <p>No attack paths found</p>
                    </div>
                  ) : (
                    <div className="space-y-3">
                      {attackPaths.map((path) => (
                        <div
                          key={path.id}
                          className={`p-3 rounded-lg border cursor-pointer transition-colors ${
                            selectedPath?.id === path.id 
                              ? "border-blue-500 bg-blue-50 dark:bg-blue-900/20" 
                              : "hover:bg-muted/50"
                          }`}
                          onClick={() => setSelectedPath(path)}
                        >
                          <div className="flex items-center justify-between mb-2">
                            <span className="font-medium">{path.name}</span>
                            <Badge className={getSeverityColor(path.severity)}>
                              {path.severity}
                            </Badge>
                          </div>
                          <p className="text-sm text-muted-foreground line-clamp-2">{path.description}</p>
                          <div className="flex items-center gap-4 mt-2 text-xs text-muted-foreground">
                            <span>{path.totalNodes} nodes</span>
                            <span>{path.totalEdges} edges</span>
                            {path.isActive && (
                              <Badge variant="destructive" className="text-xs">Active</Badge>
                            )}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </CardContent>
              </Card>
            </div>

            <div className="lg:col-span-2 space-y-4">
              {selectedPath ? (
                <>
                  <Card>
                    <CardHeader>
                      <div className="flex items-center justify-between">
                        <div>
                          <CardTitle>{shownPath!.name}</CardTitle>
                          <CardDescription>{shownPath!.description}</CardDescription>
                        </div>
                        <Badge className={getSeverityColor(shownPath!.severity)}>
                          {shownPath!.severity}
                        </Badge>
                      </div>
                    </CardHeader>
                    <CardContent>
                      {renderAttackGraph()}
                    </CardContent>
                  </Card>

                  <div className="grid grid-cols-2 gap-4">
                    <Card>
                      <CardHeader>
                        <CardTitle className="text-base">Kill Chain Coverage</CardTitle>
                      </CardHeader>
                      <CardContent>
                        <div className="space-y-2">
                          {killChainPhases.map((phase, idx) => {
                            const isActive = shownPath!.killChainPhases?.includes(phase);
                            return (
                              <div key={phase ?? idx} className="flex items-center gap-2">
                                <div className={`w-3 h-3 rounded-full ${isActive ? "bg-red-500" : "bg-gray-300"}`} />
                                <span className={`text-sm ${isActive ? "font-medium" : "text-muted-foreground"}`}>
                                  {phase}
                                </span>
                              </div>
                            );
                          })}
                        </div>
                      </CardContent>
                    </Card>

                    <Card>
                      <CardHeader>
                        <CardTitle className="text-base">MITRE ATT&CK Techniques</CardTitle>
                      </CardHeader>
                      <CardContent>
                        <div className="flex flex-wrap gap-2">
                          {/* Compute first, then branch on LENGTH: `[].map(…) || fallback`
                              never showed the fallback because an empty array is truthy. */}
                          {(() => {
                            const techs = (pathDetails?.nodes ?? [])
                              .flatMap(n => n.mitreTechniques || [])
                              .filter((v, i, a) => a.indexOf(v) === i)
                              .slice(0, 8);
                            return techs.length > 0 ? techs.map((technique, idx) => (
                              <Badge key={technique ?? idx} variant="outline" className="text-xs">
                                {technique}
                              </Badge>
                            )) : (
                              <p className="text-sm text-muted-foreground">No techniques identified</p>
                            );
                          })()}
                        </div>
                      </CardContent>
                    </Card>
                  </div>
                </>
              ) : (
                <Card>
                  <CardContent className="p-12 text-center">
                    <GitBranch className="h-12 w-12 mx-auto text-muted-foreground mb-4" />
                    <h3 className="text-lg font-medium mb-2">Select an Attack Path</h3>
                    <p className="text-muted-foreground">Choose an attack path from the list to visualize the attack progression</p>
                  </CardContent>
                </Card>
              )}
            </div>
          </div>
        </div>
      </div>
    </RoleGuard>
  );
}