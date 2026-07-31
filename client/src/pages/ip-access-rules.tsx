import { useState, useEffect } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useQuery, useMutation } from "@tanstack/react-query";
import { useAuth } from "@/hooks/useAuth";
import { apiJson, queryClient } from "@/lib/queryClient";
import { isUnauthorizedError } from "@/lib/authUtils";
import { useToast } from "@/hooks/use-toast";
import { Link } from "wouter";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Badge } from "@/components/ui/badge";
import {
  Table, TableBody, TableCell, TableHead, TableHeader, TableRow,
} from "@/components/ui/table";
import {
  Select, SelectContent, SelectItem, SelectTrigger, SelectValue,
} from "@/components/ui/select";
import { Shield, Plus, Trash2, ArrowLeft, Globe, Lock, RefreshCw, AlertTriangle, Check } from "lucide-react";

interface IpAccessRule {
  id: number;
  ruleType: string;
  ipAddress: string;
  cidrRange: string | null;
  description: string | null;
  status: string;
  createdAt: string;
  expiresAt: string | null;
}

export default function IpAccessRules() {
  const { user } = useAuth();
  const { toast } = useToast();
  const [ruleType, setRuleType] = useState("allow");
  const [ipAddress, setIpAddress] = useState("");
  const [cidrRange, setCidrRange] = useState("");
  const [description, setDescription] = useState("");
  const [expiresAt, setExpiresAt] = useState("");

  // Auth is enforced globally in App.tsx (this route only mounts when
  // authenticated). The old `if (!user) → /api/login` effect fired during the
  // auth-loading window and bounced the page — removed.

  const { data: rules, isLoading, isError: rulesError } = useQuery<IpAccessRule[]>({
    queryKey: ["/api/ip-access-rules"],
  });

  const createMutation = useMutation({
    mutationFn: async (body: { ruleType: string; ipAddress: string; cidrRange?: string; description?: string; expiresAt?: string }) => {
      return apiJson<IpAccessRule>("/api/ip-access-rules", "POST", body);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/ip-access-rules"] });
      setIpAddress("");
      setCidrRange("");
      setDescription("");
      setExpiresAt("");
      toast({ title: "Rule Created", description: "IP access rule has been added." });
    },
    onError: (error: any) => {
      if (isUnauthorizedError(error)) {
        window.location.href = "/api/login";
        return;
      }
      toast({ title: "Error", description: error?.message || 'Operation failed', variant: "destructive" });
    },
  });

  const toggleMutation = useMutation({
    mutationFn: async ({ id, status }: { id: number; status: string }) => {
      const newStatus = status === "active" ? "inactive" : "active";
      return apiJson(`/api/ip-access-rules/${id}`, "PATCH", { status: newStatus });
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/ip-access-rules"] });
      toast({ title: "Rule Updated", description: "Rule status has been toggled." });
    },
    onError: (error: any) => {
      if (isUnauthorizedError(error)) {
        window.location.href = "/api/login";
        return;
      }
      toast({ title: "Error", description: error?.message || 'Operation failed', variant: "destructive" });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: async (id: number) => {
      return apiJson(`/api/ip-access-rules/${id}`, "DELETE");
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/ip-access-rules"] });
      toast({ title: "Rule Deleted", description: "IP access rule has been removed." });
    },
    onError: (error: any) => {
      if (isUnauthorizedError(error)) {
        window.location.href = "/api/login";
        return;
      }
      toast({ title: "Error", description: error?.message || 'Operation failed', variant: "destructive" });
    },
  });

  const handleCreate = () => {
    if (!ipAddress.trim()) {
      toast({ title: "Validation Error", description: "Please enter an IP address.", variant: "destructive" });
      return;
    }
    createMutation.mutate({
      ruleType,
      ipAddress: ipAddress.trim(),
      ...(cidrRange ? { cidrRange } : {}),
      ...(description ? { description } : {}),
      ...(expiresAt ? { expiresAt } : {}),
    });
  };

  const allRules = rules || [];
  const totalRules = allRules.length;
  const allowRules = allRules.filter((r) => r.ruleType === "allow").length;
  const blockRules = allRules.filter((r) => r.ruleType === "block").length;
  const expiredRules = allRules.filter((r) => r.expiresAt && new Date(r.expiresAt) < new Date()).length;

  if (!user) return null;

  return (
    <RoleGuard minimum="admin" fallback="page">
    <div className="min-h-screen bg-gray-50 dark:bg-gray-950">
      <div className="border-b border-gray-200 dark:border-gray-800 bg-white dark:bg-gray-900/80 backdrop-blur">
        <div className="container mx-auto px-6 py-4 flex items-center gap-4">
          <Button variant="ghost" size="sm" className="text-gray-600 dark:text-gray-400 hover:text-gray-900 dark:hover:text-white" onClick={() => window.history.back()}>
            <ArrowLeft className="h-4 w-4 mr-2" />
            Back
          </Button>
          <div className="flex items-center gap-3">
            <Globe className="h-6 w-6 text-cyan-500" />
            <h1 className="text-xl font-bold text-gray-900 dark:text-white">IP Access Rules</h1>
          </div>
        </div>
      </div>

      <main className="container mx-auto px-6 py-6 space-y-6">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          <Card className="bg-white dark:bg-gray-900 border-gray-200 dark:border-gray-800">
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-medium text-gray-700 dark:text-gray-300 flex items-center gap-2">
                <Globe className="h-4 w-4 text-cyan-500" />
                Total Rules
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="text-4xl font-bold text-gray-900 dark:text-white">{totalRules}</div>
            </CardContent>
          </Card>
          <Card className="bg-white dark:bg-gray-900 border-gray-200 dark:border-gray-800">
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-medium text-gray-700 dark:text-gray-300 flex items-center gap-2">
                <Check className="h-4 w-4 text-green-500" />
                Allow Rules
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="text-4xl font-bold text-green-600 dark:text-green-400">{allowRules}</div>
            </CardContent>
          </Card>
          <Card className="bg-white dark:bg-gray-900 border-gray-200 dark:border-gray-800">
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-medium text-gray-700 dark:text-gray-300 flex items-center gap-2">
                <Lock className="h-4 w-4 text-red-500" />
                Block Rules
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="text-4xl font-bold text-red-600 dark:text-red-400">{blockRules}</div>
            </CardContent>
          </Card>
          <Card className="bg-white dark:bg-gray-900 border-gray-200 dark:border-gray-800">
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-medium text-gray-700 dark:text-gray-300 flex items-center gap-2">
                <AlertTriangle className="h-4 w-4 text-yellow-500" />
                Expired Rules
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="text-4xl font-bold text-yellow-600 dark:text-yellow-400">{expiredRules}</div>
            </CardContent>
          </Card>
        </div>

        <Card className="bg-white dark:bg-gray-900 border-gray-200 dark:border-gray-800">
          <CardHeader>
            <CardTitle className="text-gray-900 dark:text-white flex items-center gap-2">
              <Plus className="h-5 w-5 text-cyan-500" />
              Add New Rule
            </CardTitle>
            <CardDescription className="text-gray-500 dark:text-gray-400">
              Create a new IP access rule to allow or block traffic.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
              <div className="space-y-2">
                <Label className="text-gray-700 dark:text-gray-300">Rule Type *</Label>
                <Select value={ruleType} onValueChange={setRuleType}>
                  <SelectTrigger className="bg-gray-50 dark:bg-gray-800 border-gray-300 dark:border-gray-700 text-gray-900 dark:text-gray-100">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="allow">Allow</SelectItem>
                    <SelectItem value="block">Block</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-2">
                <Label htmlFor="ip-address" className="text-gray-700 dark:text-gray-300">IP Address *</Label>
                <Input
                  id="ip-address"
                  placeholder="e.g., 192.168.1.1"
                  value={ipAddress}
                  onChange={(e) => setIpAddress(e.target.value)}
                  className="bg-gray-50 dark:bg-gray-800 border-gray-300 dark:border-gray-700 text-gray-900 dark:text-gray-100"
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="cidr-range" className="text-gray-700 dark:text-gray-300">CIDR Range (optional)</Label>
                <Input
                  id="cidr-range"
                  placeholder="e.g., /24"
                  value={cidrRange}
                  onChange={(e) => setCidrRange(e.target.value)}
                  className="bg-gray-50 dark:bg-gray-800 border-gray-300 dark:border-gray-700 text-gray-900 dark:text-gray-100"
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="rule-expiry" className="text-gray-700 dark:text-gray-300">Expiry (optional)</Label>
                <Input
                  id="rule-expiry"
                  type="date"
                  value={expiresAt}
                  onChange={(e) => setExpiresAt(e.target.value)}
                  className="bg-gray-50 dark:bg-gray-800 border-gray-300 dark:border-gray-700 text-gray-900 dark:text-gray-100"
                />
              </div>
            </div>
            <div className="space-y-2">
              <Label htmlFor="rule-description" className="text-gray-700 dark:text-gray-300">Description (optional)</Label>
              <Input
                id="rule-description"
                placeholder="e.g., Office network"
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                className="bg-gray-50 dark:bg-gray-800 border-gray-300 dark:border-gray-700 text-gray-900 dark:text-gray-100"
              />
            </div>
            <Button
              onClick={handleCreate}
              disabled={createMutation.isPending}
              className="bg-cyan-600 hover:bg-cyan-700 text-white"
            >
              {createMutation.isPending ? (
                <RefreshCw className="h-4 w-4 mr-2 animate-spin" />
              ) : (
                <Plus className="h-4 w-4 mr-2" />
              )}
              Add Rule
            </Button>
          </CardContent>
        </Card>

        <Card className="bg-white dark:bg-gray-900 border-gray-200 dark:border-gray-800">
          <CardHeader>
            <CardTitle className="text-gray-900 dark:text-white flex items-center gap-2">
              <Shield className="h-5 w-5 text-cyan-500" />
              Access Rules
            </CardTitle>
          </CardHeader>
          <CardContent className="p-0">
            {rulesError ? (
              <div className="text-center py-8 text-red-500">
                <p>Failed to load IP rules. Please refresh the page.</p>
              </div>
            ) : isLoading ? (
              <div className="flex items-center justify-center py-12">
                <RefreshCw className="h-6 w-6 animate-spin text-cyan-500" />
              </div>
            ) : (
              <div className="overflow-x-auto">
                <Table>
                  <TableHeader>
                    <TableRow className="border-gray-200 dark:border-gray-800 hover:bg-transparent">
                      <TableHead className="text-gray-600 dark:text-gray-400">IP Address</TableHead>
                      <TableHead className="text-gray-600 dark:text-gray-400">CIDR</TableHead>
                      <TableHead className="text-gray-600 dark:text-gray-400">Type</TableHead>
                      <TableHead className="text-gray-600 dark:text-gray-400">Description</TableHead>
                      <TableHead className="text-gray-600 dark:text-gray-400">Status</TableHead>
                      <TableHead className="text-gray-600 dark:text-gray-400">Created</TableHead>
                      <TableHead className="text-gray-600 dark:text-gray-400">Expiry</TableHead>
                      <TableHead className="text-gray-600 dark:text-gray-400">Actions</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {allRules.length === 0 ? (
                      <TableRow>
                        <TableCell colSpan={8} className="text-center py-12 text-gray-500 dark:text-gray-400">
                          <Globe className="h-8 w-8 mx-auto mb-2 opacity-50" />
                          No IP access rules configured.
                        </TableCell>
                      </TableRow>
                    ) : (
                      allRules.map((rule) => (
                        <TableRow key={rule.id} className="border-gray-200 dark:border-gray-800 hover:bg-gray-50 dark:hover:bg-gray-800/50">
                          <TableCell className="text-gray-900 dark:text-gray-200 font-mono text-sm">{rule.ipAddress}</TableCell>
                          <TableCell className="text-gray-700 dark:text-gray-300 font-mono text-sm">{rule.cidrRange || "—"}</TableCell>
                          <TableCell>
                            {rule.ruleType === "allow" ? (
                              <Badge className="bg-green-100 text-green-700 dark:bg-green-950/30 dark:text-green-400 border-green-500/30">
                                <Check className="h-3 w-3 mr-1" />
                                Allow
                              </Badge>
                            ) : (
                              <Badge className="bg-red-100 text-red-700 dark:bg-red-950/30 dark:text-red-400 border-red-500/30">
                                <Lock className="h-3 w-3 mr-1" />
                                Block
                              </Badge>
                            )}
                          </TableCell>
                          <TableCell className="text-gray-700 dark:text-gray-300 text-sm max-w-[200px] truncate">
                            {rule.description || "—"}
                          </TableCell>
                          <TableCell>
                            {rule.status === "active" ? (
                              <Badge variant="outline" className="border-green-500/30 text-green-700 dark:text-green-400 bg-green-50 dark:bg-green-950/30">
                                Active
                              </Badge>
                            ) : (
                              <Badge variant="outline" className="border-gray-500/30 text-gray-600 dark:text-gray-400 bg-gray-50 dark:bg-gray-800">
                                Inactive
                              </Badge>
                            )}
                          </TableCell>
                          <TableCell className="text-gray-700 dark:text-gray-300 text-sm">
                            {rule.createdAt && !isNaN(new Date(rule.createdAt).getTime()) ? new Date(rule.createdAt).toLocaleDateString() : "—"}
                          </TableCell>
                          <TableCell className="text-gray-700 dark:text-gray-300 text-sm">
                            {rule.expiresAt && !isNaN(new Date(rule.expiresAt).getTime()) ? new Date(rule.expiresAt).toLocaleDateString() : "Never"}
                          </TableCell>
                          <TableCell>
                            <div className="flex items-center gap-1">
                              <Button
                                variant="ghost"
                                size="sm"
                                className="text-gray-600 dark:text-gray-400 hover:text-gray-900 dark:hover:text-white hover:bg-gray-100 dark:hover:bg-gray-800"
                                onClick={() => toggleMutation.mutate({ id: rule.id, status: rule.status })}
                                disabled={toggleMutation.isPending}
                              >
                                {rule.status === "active" ? "Deactivate" : "Activate"}
                              </Button>
                              <Button
                                variant="ghost"
                                size="sm"
                                className="text-red-600 dark:text-red-400 hover:text-red-700 dark:hover:text-red-300 hover:bg-red-50 dark:hover:bg-red-950/30"
                                onClick={() => deleteMutation.mutate(rule.id)}
                                disabled={deleteMutation.isPending}
                                aria-label={`Delete IP access rule ${rule.id}`}
                              >
                                <Trash2 className="h-4 w-4" />
                              </Button>
                            </div>
                          </TableCell>
                        </TableRow>
                      ))
                    )}
                  </TableBody>
                </Table>
              </div>
            )}
          </CardContent>
        </Card>
      </main>
    </div>
    </RoleGuard>
  );
}
