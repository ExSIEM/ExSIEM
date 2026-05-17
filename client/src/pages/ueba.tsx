import { useState, useEffect } from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Progress } from "@/components/ui/progress";
import { useToast } from "@/hooks/use-toast";
import { useWebSocket } from "@/hooks/use-websocket";
import { apiJson } from "@/lib/queryClient";
import SIEMNavigation from "@/components/SIEMNavigation";
import { 
  User,
  AlertTriangle,
  Shield,
  TrendingUp,
  Clock,
  MapPin,
  Monitor,
  Activity,
  Eye,
  Search,
  Loader2,
  ChevronRight,
  Calendar,
  Laptop,
  Globe
} from "lucide-react";

interface UserProfile {
  id: string;
  username: string;
  email: string;
  department: string;
  role: string;
  riskScore: number;
  riskLevel: string;
  riskFactors: any;
  behaviorBaselineComplete: boolean;
  normalLocations: string[];
  normalDevices: string[];
  normalApplications: string[];
  averageSessionDuration: number;
  lastActivityAt: string;
  lastLoginAt: string;
  lastAnomalyAt: string;
  anomalyCount30Days: number;
  isWatched: boolean;
  watchReason: string;
  createdAt: string;
  anomalies?: Anomaly[];
}

interface Anomaly {
  id: string;
  userProfileId: string;
  anomalyType: string;
  anomalyCategory: string;
  severity: string;
  riskContribution: number;
  description: string;
  detectedAt: string;
  eventTimestamp: string;
  baselineDeviation: number;
  sourceIp: string;
  sourceLocation: string;
  deviceInfo: string;
  applicationAccessed: string;
  resourceAccessed: string;
  actionType: string;
  status: string;
  assignedTo: string;
  resolvedAt: string;
}

interface RiskRule {
  id: string;
  name: string;
  description: string;
  ruleCategory: string;
  isEnabled: boolean;
  isSystemRule: boolean;
  riskScoreImpact: number;
  anomalyType: string;
  anomalySeverity: string;
  triggerCount: number;
  lastTriggeredAt: string;
}

const anomalyTypes = [
  { value: "impossible_travel", label: "Impossible Travel", icon: Globe },
  { value: "unusual_hours", label: "Unusual Hours", icon: Clock },
  { value: "excessive_access", label: "Excessive Data Access", icon: Activity },
  { value: "privilege_escalation", label: "Privilege Escalation", icon: TrendingUp },
  { value: "data_hoarding", label: "Data Hoarding", icon: Activity },
  { value: "new_device", label: "New Device", icon: Laptop },
  { value: "failed_auth_spike", label: "Failed Auth Spike", icon: AlertTriangle },
];

export default function UebaPage() {
  const [selectedUser, setSelectedUser] = useState<UserProfile | null>(null);
  const [riskLevelFilter, setRiskLevelFilter] = useState<string>("");
  const [searchQuery, setSearchQuery] = useState("");
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const { subscribe } = useWebSocket();

  // Subscribe to real-time BLADE anomaly detections
  useEffect(() => {
    const unsubAnomaly = subscribe("ueba_anomalies", (data: any) => {
      queryClient.invalidateQueries({ queryKey: ["/api/ueba/anomalies"] });
      queryClient.invalidateQueries({ queryKey: ["/api/ueba/user-profiles"] });
      toast({ title: `BLADE: ${data.anomalyType || "Anomaly Detected"}`, description: data.severity ? `Severity: ${data.severity}` : undefined });
    });
    const unsubThreat = subscribe("threat_intel_match", (data: any) => {
      toast({ title: `Threat Intel Match`, description: `${data.matches || 0} IOC matches from ${data.feed || "feed"}` });
    });
    return () => { unsubAnomaly(); unsubThreat(); };
  }, [subscribe, queryClient, toast]);

  const { data: userProfilesData = [], isLoading: usersLoading } = useQuery<UserProfile[]>({
    queryKey: ["/api/ueba/user-profiles", riskLevelFilter],
    queryFn: async () => {
      const url = riskLevelFilter && riskLevelFilter !== "all"
        ? `/api/ueba/user-profiles?riskLevel=${riskLevelFilter}`
        : "/api/ueba/user-profiles";
      const res = await fetch(url, { credentials: "include" });
      const data = await res.json();
      return Array.isArray(data) ? data : [];
    },
  });
  const userProfiles = Array.isArray(userProfilesData) ? userProfilesData : [];

  const { data: anomaliesData = [] } = useQuery<Anomaly[]>({
    queryKey: ["/api/ueba/anomalies"],
    refetchInterval: 30000,  // Auto-refresh every 30s for new detections
  });
  const anomalies = Array.isArray(anomaliesData) ? anomaliesData : [];

  const { data: riskRulesData = [] } = useQuery<RiskRule[]>({
    queryKey: ["/api/ueba/risk-rules"],
  });
  const riskRules = Array.isArray(riskRulesData) ? riskRulesData : [];

  // BLADE engine detector stats
  const { data: bladeStats } = useQuery<any>({
    queryKey: ["/api/blade/detectors"],
  });

  const { data: userDetails } = useQuery<UserProfile>({
    queryKey: ["/api/ueba/user-profiles", selectedUser?.id],
    queryFn: async () => {
      const res = await fetch(`/api/ueba/user-profiles/${selectedUser?.id}`, { credentials: "include" });
      return res.json();
    },
    enabled: !!selectedUser?.id,
  });

  const updateAnomalyMutation = useMutation({
    mutationFn: async ({ id, status }: { id: string; status: string }) =>
      apiJson(`/api/ueba/anomalies/${id}`, "PATCH", { status }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/ueba/anomalies"] });
      toast({ title: "Anomaly status updated" });
    },
    onError: (e: any) => {
      toast({ title: "Failed to update anomaly", description: e?.message, variant: "destructive" });
    },
  });

  const watchUserMutation = useMutation({
    mutationFn: async ({ id, isWatched, reason }: { id: string; isWatched: boolean; reason?: string }) =>
      apiJson(`/api/ueba/user-profiles/${id}`, "PATCH", { isWatched, watchReason: reason }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/ueba/user-profiles"] });
      toast({ title: "User watch status updated" });
    },
    onError: (e: any) => {
      toast({ title: "Failed to update watch status", description: e?.message, variant: "destructive" });
    },
  });

  const getRiskColor = (riskLevel: string) => {
    switch (riskLevel) {
      case "critical": return "text-red-600 bg-red-100 dark:bg-red-900/20";
      case "high": return "text-orange-600 bg-orange-100 dark:bg-orange-900/20";
      case "medium": return "text-yellow-600 bg-yellow-100 dark:bg-yellow-900/20";
      case "low": return "text-green-600 bg-green-100 dark:bg-green-900/20";
      default: return "text-gray-600 bg-gray-100";
    }
  };

  const getRiskProgressColor = (score: number) => {
    if (score >= 80) return "bg-red-500";
    if (score >= 60) return "bg-orange-500";
    if (score >= 40) return "bg-yellow-500";
    return "bg-green-500";
  };

  const filteredUsers = userProfiles.filter(user => 
    !searchQuery || 
    user.username.toLowerCase().includes(searchQuery.toLowerCase()) ||
    user.email?.toLowerCase().includes(searchQuery.toLowerCase()) ||
    user.department?.toLowerCase().includes(searchQuery.toLowerCase())
  );

  const highRiskUsers = userProfiles.filter(u => u.riskLevel === "high" || u.riskLevel === "critical").length;
  const newAnomalies = anomalies.filter(a => a.status === "new").length;
  const watchedUsers = userProfiles.filter(u => u.isWatched).length;
  const activeRules = riskRules.filter(r => r.isEnabled).length;

  return (
    <div className="min-h-screen bg-gray-50 dark:bg-gray-900">
      <SIEMNavigation 
        title="User Behavior Analytics" 
        icon={User}
        backTo="/"
      />

      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
        <div className="flex items-center justify-between mb-6">
          <div>
            <h2 className="text-2xl font-bold">User & Entity Behavior Analytics (UEBA)</h2>
            <p className="text-muted-foreground">Detect insider threats and anomalous user behavior</p>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-4 gap-4 mb-6">
          <Card>
            <CardContent className="p-4">
              <div className="flex items-center gap-2">
                <User className="h-5 w-5 text-blue-600" />
                <div>
                  <p className="text-2xl font-bold">{userProfiles.length}</p>
                  <p className="text-sm text-muted-foreground">Monitored Users</p>
                </div>
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="p-4">
              <div className="flex items-center gap-2">
                <AlertTriangle className="h-5 w-5 text-red-600" />
                <div>
                  <p className="text-2xl font-bold">{highRiskUsers}</p>
                  <p className="text-sm text-muted-foreground">High Risk Users</p>
                </div>
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="p-4">
              <div className="flex items-center gap-2">
                <Activity className="h-5 w-5 text-orange-600" />
                <div>
                  <p className="text-2xl font-bold">{newAnomalies}</p>
                  <p className="text-sm text-muted-foreground">New Anomalies</p>
                </div>
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="p-4">
              <div className="flex items-center gap-2">
                <Eye className="h-5 w-5 text-purple-600" />
                <div>
                  <p className="text-2xl font-bold">{watchedUsers}</p>
                  <p className="text-sm text-muted-foreground">Watched Users</p>
                </div>
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="p-4">
              <div className="flex items-center gap-2">
                <Shield className="h-5 w-5 text-cyan-600" />
                <div>
                  <p className="text-2xl font-bold">{bladeStats?.totalDetectors || 0}</p>
                  <p className="text-sm text-muted-foreground">BLADE Detectors ({bladeStats?.tactics || 0} tactics)</p>
                </div>
              </div>
            </CardContent>
          </Card>
        </div>

        <Tabs defaultValue="users" className="space-y-4">
          <TabsList>
            <TabsTrigger value="users">User Profiles</TabsTrigger>
            <TabsTrigger value="anomalies">Anomalies</TabsTrigger>
            <TabsTrigger value="rules">Risk Rules</TabsTrigger>
            <TabsTrigger value="blade">BLADE Detectors</TabsTrigger>
          </TabsList>

          <TabsContent value="users" className="space-y-4">
            <div className="flex items-center gap-4 mb-4">
              <div className="relative flex-1 max-w-md">
                <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
                <Input
                  placeholder="Search users..."
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  className="pl-10"
                />
              </div>
              <Select value={riskLevelFilter} onValueChange={setRiskLevelFilter}>
                <SelectTrigger className="w-40">
                  <SelectValue placeholder="All Risk Levels" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All Levels</SelectItem>
                  <SelectItem value="critical">Critical</SelectItem>
                  <SelectItem value="high">High</SelectItem>
                  <SelectItem value="medium">Medium</SelectItem>
                  <SelectItem value="low">Low</SelectItem>
                </SelectContent>
              </Select>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
              <div className="lg:col-span-1 space-y-4 max-h-[600px] overflow-y-auto">
                {usersLoading ? (
                  <div className="flex items-center justify-center py-12">
                    <Loader2 className="h-6 w-6 animate-spin" />
                  </div>
                ) : filteredUsers.length === 0 ? (
                  <Card>
                    <CardContent className="p-8 text-center">
                      <User className="h-8 w-8 mx-auto text-muted-foreground mb-2" />
                      <p className="text-muted-foreground">No users found</p>
                    </CardContent>
                  </Card>
                ) : (
                  filteredUsers.map((user) => (
                    <Card
                      key={user.id}
                      className={`cursor-pointer transition-colors ${
                        selectedUser?.id === user.id 
                          ? "border-blue-500 bg-blue-50 dark:bg-blue-900/20" 
                          : "hover:bg-gray-50 dark:hover:bg-gray-800"
                      }`}
                      onClick={() => setSelectedUser(user)}
                    >
                      <CardContent className="p-4">
                        <div className="flex items-center justify-between mb-2">
                          <div className="flex items-center gap-3">
                            <div className={`p-2 rounded-full ${getRiskColor(user.riskLevel)}`}>
                              <User className="h-4 w-4" />
                            </div>
                            <div>
                              <p className="font-medium">{user.username}</p>
                              <p className="text-xs text-muted-foreground">{user.department || "No department"}</p>
                            </div>
                          </div>
                          {user.isWatched && (
                            <Eye className="h-4 w-4 text-purple-600" />
                          )}
                        </div>
                        <div className="space-y-2">
                          <div className="flex items-center justify-between text-sm">
                            <span>Risk Score</span>
                            <span className="font-medium">{user.riskScore?.toFixed(0) || 0}%</span>
                          </div>
                          <Progress 
                            value={user.riskScore || 0} 
                            className={`h-2 ${getRiskProgressColor(user.riskScore || 0)}`}
                          />
                          <div className="flex items-center justify-between text-xs text-muted-foreground">
                            <span>{user.anomalyCount30Days || 0} anomalies (30d)</span>
                            <Badge variant="outline" className={getRiskColor(user.riskLevel)}>
                              {user.riskLevel}
                            </Badge>
                          </div>
                        </div>
                      </CardContent>
                    </Card>
                  ))
                )}
              </div>

              <div className="lg:col-span-2">
                {selectedUser ? (
                  <div className="space-y-4">
                    <Card>
                      <CardHeader>
                        <div className="flex items-center justify-between">
                          <div className="flex items-center gap-4">
                            <div className={`p-4 rounded-full ${getRiskColor(selectedUser.riskLevel)}`}>
                              <User className="h-8 w-8" />
                            </div>
                            <div>
                              <CardTitle>{selectedUser.username}</CardTitle>
                              <CardDescription>{selectedUser.email}</CardDescription>
                            </div>
                          </div>
                          <Button
                            variant={selectedUser.isWatched ? "destructive" : "outline"}
                            onClick={() => watchUserMutation.mutate({
                              id: selectedUser.id,
                              isWatched: !selectedUser.isWatched,
                              reason: "Manual watch"
                            })}
                          >
                            <Eye className="h-4 w-4 mr-2" />
                            {selectedUser.isWatched ? "Stop Watching" : "Watch User"}
                          </Button>
                        </div>
                      </CardHeader>
                      <CardContent>
                        <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-6">
                          <div className="text-center p-3 bg-gray-50 dark:bg-gray-800 rounded-lg">
                            <p className="text-2xl font-bold">{selectedUser.riskScore?.toFixed(0) || 0}</p>
                            <p className="text-xs text-muted-foreground">Risk Score</p>
                          </div>
                          <div className="text-center p-3 bg-gray-50 dark:bg-gray-800 rounded-lg">
                            <p className="text-2xl font-bold">{selectedUser.anomalyCount30Days || 0}</p>
                            <p className="text-xs text-muted-foreground">Anomalies (30d)</p>
                          </div>
                          <div className="text-center p-3 bg-gray-50 dark:bg-gray-800 rounded-lg">
                            <p className="text-2xl font-bold">{selectedUser.normalDevices?.length || 0}</p>
                            <p className="text-xs text-muted-foreground">Known Devices</p>
                          </div>
                          <div className="text-center p-3 bg-gray-50 dark:bg-gray-800 rounded-lg">
                            <p className="text-2xl font-bold">{selectedUser.normalLocations?.length || 0}</p>
                            <p className="text-xs text-muted-foreground">Known Locations</p>
                          </div>
                        </div>

                        <div className="grid grid-cols-2 gap-4 text-sm">
                          <div>
                            <p className="text-muted-foreground mb-1">Department</p>
                            <p className="font-medium">{selectedUser.department || "Not specified"}</p>
                          </div>
                          <div>
                            <p className="text-muted-foreground mb-1">Role</p>
                            <p className="font-medium">{selectedUser.role || "Not specified"}</p>
                          </div>
                          <div>
                            <p className="text-muted-foreground mb-1">Last Login</p>
                            <p className="font-medium">
                              {selectedUser.lastLoginAt 
                                ? new Date(selectedUser.lastLoginAt).toLocaleString()
                                : "Never"}
                            </p>
                          </div>
                          <div>
                            <p className="text-muted-foreground mb-1">Last Anomaly</p>
                            <p className="font-medium">
                              {selectedUser.lastAnomalyAt 
                                ? new Date(selectedUser.lastAnomalyAt).toLocaleString()
                                : "None"}
                            </p>
                          </div>
                        </div>
                      </CardContent>
                    </Card>

                    <Card>
                      <CardHeader>
                        <CardTitle className="text-base">Recent Anomalies</CardTitle>
                      </CardHeader>
                      <CardContent>
                        {(userDetails?.anomalies || []).length === 0 ? (
                          <div className="text-center py-6 text-muted-foreground">
                            <Shield className="h-8 w-8 mx-auto mb-2 text-green-600" />
                            <p>No anomalies detected for this user</p>
                          </div>
                        ) : (
                          <div className="space-y-3">
                            {(userDetails?.anomalies || []).slice(0, 5).map((anomaly) => (
                              <div key={anomaly.id} className="flex items-center justify-between p-3 border rounded-lg">
                                <div className="flex items-center gap-3">
                                  <AlertTriangle className={`h-5 w-5 ${
                                    anomaly.severity === "critical" ? "text-red-600" :
                                    anomaly.severity === "high" ? "text-orange-600" :
                                    anomaly.severity === "medium" ? "text-yellow-600" : "text-green-600"
                                  }`} />
                                  <div>
                                    <p className="font-medium text-sm">{anomaly.description}</p>
                                    <p className="text-xs text-muted-foreground">
                                      {anomaly.anomalyType.replace(/_/g, " ")} • {new Date(anomaly.detectedAt).toLocaleString()}
                                    </p>
                                  </div>
                                </div>
                                <Badge className={getRiskColor(anomaly.severity)}>{anomaly.severity}</Badge>
                              </div>
                            ))}
                          </div>
                        )}
                      </CardContent>
                    </Card>
                  </div>
                ) : (
                  <Card>
                    <CardContent className="p-12 text-center">
                      <User className="h-12 w-12 mx-auto text-muted-foreground mb-4" />
                      <h3 className="text-lg font-medium mb-2">Select a User</h3>
                      <p className="text-muted-foreground">Choose a user from the list to view their behavior profile and anomalies</p>
                    </CardContent>
                  </Card>
                )}
              </div>
            </div>
          </TabsContent>

          <TabsContent value="anomalies" className="space-y-4">
            <BladeNaturalLanguageSearch />
            <Card>
              <CardHeader>
                <CardTitle>Recent Anomalies</CardTitle>
                <CardDescription>Behavioral anomalies detected across all monitored users</CardDescription>
              </CardHeader>
              <CardContent>
                {anomalies.length === 0 ? (
                  <div className="text-center py-12 text-muted-foreground">
                    <Shield className="h-12 w-12 mx-auto mb-4 text-green-600" />
                    <h3 className="text-lg font-medium mb-2">No Anomalies Detected</h3>
                    <p>All user behavior appears normal</p>
                  </div>
                ) : (
                  <div className="space-y-4">
                    {anomalies.map((anomaly) => (
                      <div key={anomaly.id} className="flex items-start justify-between p-4 border rounded-lg">
                        <div className="flex items-start gap-4">
                          <AlertTriangle className={`h-6 w-6 mt-1 ${
                            anomaly.severity === "critical" ? "text-red-600" :
                            anomaly.severity === "high" ? "text-orange-600" :
                            anomaly.severity === "medium" ? "text-yellow-600" : "text-green-600"
                          }`} />
                          <div>
                            <div className="flex items-center gap-2 mb-1">
                              <Badge variant="outline">{anomaly.anomalyType.replace(/_/g, " ")}</Badge>
                              <Badge className={getRiskColor(anomaly.severity)}>{anomaly.severity}</Badge>
                              <Badge variant="secondary">{anomaly.status}</Badge>
                            </div>
                            <p className="font-medium">{anomaly.description}</p>
                            <div className="flex items-center gap-4 mt-2 text-xs text-muted-foreground">
                              {anomaly.sourceIp && <span>IP: {anomaly.sourceIp}</span>}
                              {anomaly.sourceLocation && (
                                <span className="flex items-center gap-1">
                                  <MapPin className="h-3 w-3" />
                                  {anomaly.sourceLocation}
                                </span>
                              )}
                              {anomaly.deviceInfo && (
                                <span className="flex items-center gap-1">
                                  <Monitor className="h-3 w-3" />
                                  {anomaly.deviceInfo}
                                </span>
                              )}
                              <span className="flex items-center gap-1">
                                <Calendar className="h-3 w-3" />
                                {new Date(anomaly.detectedAt).toLocaleString()}
                              </span>
                            </div>
                          </div>
                        </div>
                        <div className="flex gap-2">
                          {anomaly.status === "new" && (
                            <>
                              <Button
                                variant="outline"
                                size="sm"
                                onClick={() => updateAnomalyMutation.mutate({ id: anomaly.id, status: "investigating" })}
                              >
                                Investigate
                              </Button>
                              <Button
                                variant="ghost"
                                size="sm"
                                onClick={() => updateAnomalyMutation.mutate({ id: anomaly.id, status: "false_positive" })}
                              >
                                False Positive
                              </Button>
                            </>
                          )}
                          {anomaly.status === "investigating" && (
                            <>
                              <Button
                                variant="outline"
                                size="sm"
                                onClick={() => updateAnomalyMutation.mutate({ id: anomaly.id, status: "confirmed" })}
                              >
                                Confirm
                              </Button>
                              <Button
                                variant="outline"
                                size="sm"
                                onClick={() => updateAnomalyMutation.mutate({ id: anomaly.id, status: "resolved" })}
                              >
                                Resolve
                              </Button>
                              <Button
                                variant="ghost"
                                size="sm"
                                onClick={() => updateAnomalyMutation.mutate({ id: anomaly.id, status: "false_positive" })}
                              >
                                False Positive
                              </Button>
                            </>
                          )}
                          {anomaly.status === "confirmed" && (
                            <Button
                              variant="outline"
                              size="sm"
                              onClick={() => updateAnomalyMutation.mutate({ id: anomaly.id, status: "resolved" })}
                            >
                              Resolve
                            </Button>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </CardContent>
            </Card>
          </TabsContent>

          <TabsContent value="rules" className="space-y-4">
            <Card>
              <CardHeader>
                <CardTitle>Risk Detection Rules</CardTitle>
                <CardDescription>Rules that trigger anomaly detection and risk score adjustments</CardDescription>
              </CardHeader>
              <CardContent>
                {riskRules.length === 0 ? (
                  <div className="text-center py-12 text-muted-foreground">
                    <Shield className="h-12 w-12 mx-auto mb-4" />
                    <h3 className="text-lg font-medium mb-2">No Risk Rules Configured</h3>
                    <p>Add rules to detect specific user behavior patterns</p>
                  </div>
                ) : (
                  <div className="space-y-4">
                    {riskRules.map((rule) => (
                      <div key={rule.id} className="flex items-center justify-between p-4 border rounded-lg">
                        <div>
                          <div className="flex items-center gap-2 mb-1">
                            <h3 className="font-medium">{rule.name}</h3>
                            {rule.isSystemRule && <Badge variant="secondary">System</Badge>}
                            <Badge variant="outline">{rule.ruleCategory}</Badge>
                          </div>
                          <p className="text-sm text-muted-foreground">{rule.description}</p>
                          <div className="flex items-center gap-4 mt-2 text-xs text-muted-foreground">
                            <span>Impact: +{rule.riskScoreImpact} points</span>
                            <span>Triggered: {rule.triggerCount || 0} times</span>
                            {rule.lastTriggeredAt && (
                              <span>Last: {new Date(rule.lastTriggeredAt).toLocaleDateString()}</span>
                            )}
                          </div>
                        </div>
                        <Badge className={rule.isEnabled ? "bg-green-100 text-green-800" : "bg-gray-100 text-gray-800"}>
                          {rule.isEnabled ? "Enabled" : "Disabled"}
                        </Badge>
                      </div>
                    ))}
                  </div>
                )}
              </CardContent>
            </Card>
          </TabsContent>

          <TabsContent value="blade" className="space-y-4">
            <Card>
              <CardHeader>
                <CardTitle>BLADE — Behavioral Learning & Anomaly Detection Engine</CardTitle>
                <CardDescription>
                  {bladeStats?.totalDetectors || 0} detectors across {bladeStats?.tactics || 0} MITRE ATT&CK tactics.
                  Cycle: every {bladeStats?.config?.cycleIntervalSeconds || 300}s.
                  Baseline window: {bladeStats?.config?.baselineWindowDays || 14} days.
                  Anomaly threshold: z≥{bladeStats?.config?.anomalyZScoreThreshold || 2.5}.
                </CardDescription>
              </CardHeader>
              <CardContent>
                {bladeStats?.detectorsByTactic?.length > 0 ? (
                  <div className="space-y-4">
                    {bladeStats.detectorsByTactic.map((group: any) => (
                      <div key={group.tactic} className="border rounded-lg p-3">
                        <h4 className="font-semibold text-sm mb-2 flex items-center gap-2">
                          <Shield className="h-4 w-4 text-cyan-600" />
                          {group.tactic}
                          <span className="text-xs text-muted-foreground font-normal">({group.detectors.length} {group.detectors.length === 1 ? 'detector' : 'detectors'})</span>
                        </h4>
                        <div className="flex flex-wrap gap-2">
                          {group.detectors.map((d: string) => (
                            <span key={d} className="inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium bg-cyan-100 text-cyan-800 dark:bg-cyan-900 dark:text-cyan-200">
                              {d.replace(/_/g, " ")}
                            </span>
                          ))}
                        </div>
                      </div>
                    ))}
                  </div>
                ) : (
                  <div className="text-center py-8 text-muted-foreground">
                    <Shield className="h-8 w-8 mx-auto mb-2" />
                    <p>BLADE detector information unavailable</p>
                  </div>
                )}
              </CardContent>
            </Card>
          </TabsContent>
        </Tabs>
      </div>
    </div>
  );
}
// ══════════════════════════════════════════════════════════════════════════════
// BLADE NATURAL LANGUAGE SEARCH — Ask questions about behavioral anomalies
// ══════════════════════════════════════════════════════════════════════════════
function BladeNaturalLanguageSearch() {
  const [query, setQuery] = useState("");
  const [results, setResults] = useState<any>(null);
  const [isSearching, setIsSearching] = useState(false);
  const { toast } = useToast();

  const suggestions = [
    "Show me BLADE anomalies in the last hour",
    "Critical anomalies this week",
    "Brute force attempts today",
    "Lateral movement last 24h",
    "Privilege escalation anomalies",
    "Beaconing activity last 7 days",
  ];

  const runSearch = async (q: string) => {
    if (!q.trim()) return;
    setIsSearching(true);
    try {
      const res = await fetch("/api/logs/ai-search", {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          query: q.includes("anomal") || q.includes("BLADE") || q.includes("blade") ? q : `${q} BLADE anomalies`,
        }),
      });
      if (!res.ok) throw new Error("Search failed");
      const data = await res.json();
      setResults(data);
    } catch (e: any) {
      toast({ title: "Search failed", description: e?.message || 'Operation failed', variant: "destructive" });
    } finally {
      setIsSearching(false);
    }
  };

  return (
    <Card className="border-purple-500/40 bg-purple-50/30 dark:bg-purple-900/10">
      <CardHeader className="pb-3">
        <CardTitle className="text-base flex items-center gap-2">
          <Search className="h-4 w-4 text-purple-600" />
          Ask BLADE in natural language
        </CardTitle>
        <CardDescription className="text-xs">
          No syntax required. Uses ExQL engine under the hood.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        <div className="flex gap-2">
          <Input
            placeholder='e.g. "lateral movement attempts last hour"'
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && runSearch(query)}
            className="flex-1"
            data-testid="blade-nl-search"
          />
          <Button
            onClick={() => runSearch(query)}
            disabled={isSearching || !query.trim()}
            data-testid="btn-blade-search"
          >
            {isSearching ? <Loader2 className="h-4 w-4 animate-spin" /> : <Search className="h-4 w-4" />}
          </Button>
        </div>

        {!results && (
          <div className="flex flex-wrap gap-1.5">
            {suggestions.map((s) => (
              <button
                key={s}
                onClick={() => { setQuery(s); runSearch(s); }}
                className="text-[11px] px-2 py-1 rounded-full bg-purple-100 dark:bg-purple-900/30 text-purple-700 dark:text-purple-300 hover:bg-purple-200 dark:hover:bg-purple-900/50"
              >
                {s}
              </button>
            ))}
          </div>
        )}

        {results && (
          <div className="border-t pt-3 space-y-2">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 text-sm">
                <Badge>{results.resultCount || 0} results</Badge>
                {results.exqlQuery && (
                  <code className="text-[10px] bg-muted px-2 py-0.5 rounded font-mono">{results.exqlQuery}</code>
                )}
              </div>
              <Button variant="ghost" size="sm" onClick={() => { setResults(null); setQuery(""); }}>
                Clear
              </Button>
            </div>
            {Array.isArray(results.rows) && results.rows.length > 0 ? (
              <div className="max-h-64 overflow-y-auto space-y-1">
                {results.rows.slice(0, 25).map((row: any, i: number) => (
                  <div key={i} className="text-xs p-2 bg-background rounded border">
                    <pre className="font-mono whitespace-pre-wrap">{JSON.stringify(row, null, 2).substring(0, 300)}</pre>
                  </div>
                ))}
              </div>
            ) : (
              <p className="text-xs text-muted-foreground">No matching anomalies.</p>
            )}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
