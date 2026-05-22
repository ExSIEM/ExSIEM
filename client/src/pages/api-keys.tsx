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
import { Checkbox } from "@/components/ui/checkbox";
import {
  Table, TableBody, TableCell, TableHead, TableHeader, TableRow,
} from "@/components/ui/table";
import {
  Dialog, DialogContent, DialogHeader, DialogTitle,
} from "@/components/ui/dialog";
import { Key, Plus, Trash2, Copy, Check, ArrowLeft, AlertTriangle, RefreshCw } from "lucide-react";

interface ApiKey {
  id: number;
  name: string;
  keyPrefix: string;
  scopes: string[];
  createdAt: string;
  lastUsedAt: string | null;
  expiresAt: string | null;
  status: string;
}

const AVAILABLE_SCOPES = [
  "read:logs",
  "read:alerts",
  "read:offenses",
  "read:iocs",
  "write:iocs",
  "read:reports",
  "admin",
];

export default function ApiKeys() {
  const { user } = useAuth();
  const { toast } = useToast();
  const [name, setName] = useState("");
  const [selectedScopes, setSelectedScopes] = useState<string[]>([]);
  const [expiresAt, setExpiresAt] = useState("");
  const [showKeyDialog, setShowKeyDialog] = useState(false);
  const [rawKey, setRawKey] = useState("");
  const [copied, setCopied] = useState(false);
  useEffect(() => {
    if (!copied) return;
    const t = setTimeout(() => setCopied(false), 2000);
    return () => clearTimeout(t);
  }, [copied]);

  useEffect(() => {
    if (!user) {
      window.location.href = "/api/login";
    }
  }, [user]);

  const { data: apiKeys, isLoading, isError: apiKeysError } = useQuery<ApiKey[]>({
    queryKey: ["/api/api-keys"],
  });

  const createMutation = useMutation({
    mutationFn: async (body: { name: string; scopes: string[]; expiresAt?: string }) => {
      return apiJson<ApiKey & { rawKey: string }>("/api/api-keys", "POST", body);
    },
    onSuccess: (data) => {
      queryClient.invalidateQueries({ queryKey: ["/api/api-keys"] });
      setRawKey(data.rawKey);
      setShowKeyDialog(true);
      setName("");
      setSelectedScopes([]);
      setExpiresAt("");
      toast({ title: "API Key Created", description: "Your new API key has been generated." });
    },
    onError: (error: any) => {
      if (isUnauthorizedError(error)) {
        window.location.href = "/api/login";
        return;
      }
      toast({ title: "Error", description: error?.message || 'Operation failed', variant: "destructive" });
    },
  });

  const revokeMutation = useMutation({
    mutationFn: async (id: number) => {
      return apiJson(`/api/api-keys/${id}`, "DELETE");
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/api-keys"] });
      toast({ title: "Key Revoked", description: "The API key has been revoked." });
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
    if (!name.trim()) {
      toast({ title: "Validation Error", description: "Please enter a key name.", variant: "destructive" });
      return;
    }
    createMutation.mutate({
      name: name.trim(),
      scopes: selectedScopes,
      ...(expiresAt ? { expiresAt } : {}),
    });
  };

  const handleCopyKey = async () => {
    await navigator.clipboard.writeText(rawKey);
    setCopied(true);
    toast({ title: "Copied", description: "API key copied to clipboard." });
  };

  const toggleScope = (scope: string) => {
    setSelectedScopes((prev) =>
      prev.includes(scope) ? prev.filter((s) => s !== scope) : [...prev, scope]
    );
  };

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
            <Key className="h-6 w-6 text-cyan-500" />
            <h1 className="text-xl font-bold text-gray-900 dark:text-white">API Key Management</h1>
          </div>
        </div>
      </div>

      <main className="container mx-auto px-6 py-6 space-y-6">
        <Card className="bg-white dark:bg-gray-900 border-gray-200 dark:border-gray-800">
          <CardHeader>
            <CardTitle className="text-gray-900 dark:text-white flex items-center gap-2">
              <Plus className="h-5 w-5 text-cyan-500" />
              Create New API Key
            </CardTitle>
            <CardDescription className="text-gray-500 dark:text-gray-400">
              Generate a new API key for programmatic access to ExSIEM.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="space-y-2">
                <Label htmlFor="key-name" className="text-gray-700 dark:text-gray-300">Key Name *</Label>
                <Input
                  id="key-name"
                  placeholder="e.g., Production Integration"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  className="bg-gray-50 dark:bg-gray-800 border-gray-300 dark:border-gray-700 text-gray-900 dark:text-gray-100"
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="key-expiry" className="text-gray-700 dark:text-gray-300">Expiry Date (optional)</Label>
                <Input
                  id="key-expiry"
                  type="date"
                  value={expiresAt}
                  onChange={(e) => setExpiresAt(e.target.value)}
                  className="bg-gray-50 dark:bg-gray-800 border-gray-300 dark:border-gray-700 text-gray-900 dark:text-gray-100"
                />
              </div>
            </div>

            <div className="space-y-2">
              <Label className="text-gray-700 dark:text-gray-300">Scopes (optional)</Label>
              <div className="flex flex-wrap gap-4">
                {AVAILABLE_SCOPES.map((scope) => (
                  <div key={scope} className="flex items-center space-x-2">
                    <Checkbox
                      id={`scope-${scope}`}
                      checked={selectedScopes.includes(scope)}
                      onCheckedChange={() => toggleScope(scope)}
                    />
                    <Label
                      htmlFor={`scope-${scope}`}
                      className="text-sm text-gray-600 dark:text-gray-400 cursor-pointer font-mono"
                    >
                      {scope}
                    </Label>
                  </div>
                ))}
              </div>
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
              Generate API Key
            </Button>
          </CardContent>
        </Card>

        <Card className="bg-white dark:bg-gray-900 border-gray-200 dark:border-gray-800">
          <CardHeader>
            <CardTitle className="text-gray-900 dark:text-white flex items-center gap-2">
              <Key className="h-5 w-5 text-cyan-500" />
              API Keys
            </CardTitle>
            <CardDescription className="text-gray-500 dark:text-gray-400">
              Manage your existing API keys.
            </CardDescription>
          </CardHeader>
          <CardContent className="p-0">
            {apiKeysError ? (
              <div className="flex items-center justify-center py-12 text-red-500">
                <AlertTriangle className="h-6 w-6 mr-2" />
                Failed to load API keys.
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
                      <TableHead className="text-gray-600 dark:text-gray-400">Name</TableHead>
                      <TableHead className="text-gray-600 dark:text-gray-400">Key Prefix</TableHead>
                      <TableHead className="text-gray-600 dark:text-gray-400">Scopes</TableHead>
                      <TableHead className="text-gray-600 dark:text-gray-400">Created</TableHead>
                      <TableHead className="text-gray-600 dark:text-gray-400">Last Used</TableHead>
                      <TableHead className="text-gray-600 dark:text-gray-400">Status</TableHead>
                      <TableHead className="text-gray-600 dark:text-gray-400">Actions</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {!apiKeys || apiKeys.length === 0 ? (
                      <TableRow>
                        <TableCell colSpan={7} className="text-center py-12 text-gray-500 dark:text-gray-400">
                          <Key className="h-8 w-8 mx-auto mb-2 opacity-50" />
                          No API keys found. Create one above.
                        </TableCell>
                      </TableRow>
                    ) : (
                      apiKeys.map((key) => (
                        <TableRow key={key.id} className="border-gray-200 dark:border-gray-800 hover:bg-gray-50 dark:hover:bg-gray-800/50">
                          <TableCell className="text-gray-900 dark:text-gray-200 font-medium">{key.name}</TableCell>
                          <TableCell className="text-gray-700 dark:text-gray-300 font-mono text-sm">{key.keyPrefix}...</TableCell>
                          <TableCell>
                            <div className="flex flex-wrap gap-1">
                              {key.scopes && key.scopes.length > 0 ? (
                                key.scopes.map((scope) => (
                                  <Badge key={scope} variant="outline" className="text-xs border-cyan-500/30 text-cyan-700 dark:text-cyan-400 bg-cyan-50 dark:bg-cyan-950/30">
                                    {scope}
                                  </Badge>
                                ))
                              ) : (
                                <span className="text-gray-500 dark:text-gray-400 text-sm">None</span>
                              )}
                            </div>
                          </TableCell>
                          <TableCell className="text-gray-700 dark:text-gray-300 text-sm">
                            {key.createdAt && !isNaN(new Date(key.createdAt).getTime()) ? new Date(key.createdAt).toLocaleDateString() : "—"}
                          </TableCell>
                          <TableCell className="text-gray-700 dark:text-gray-300 text-sm">
                            {key.lastUsedAt && !isNaN(new Date(key.lastUsedAt).getTime()) ? new Date(key.lastUsedAt).toLocaleDateString() : "Never"}
                          </TableCell>
                          <TableCell>
                            {key.status === "active" ? (
                              <Badge className="bg-green-100 text-green-700 dark:bg-green-950/30 dark:text-green-400 border-green-500/30">
                                Active
                              </Badge>
                            ) : (
                              <Badge className="bg-red-100 text-red-700 dark:bg-red-950/30 dark:text-red-400 border-red-500/30">
                                Revoked
                              </Badge>
                            )}
                          </TableCell>
                          <TableCell>
                            {key.status === "active" && (
                              <Button
                                variant="ghost"
                                size="sm"
                                className="text-red-600 dark:text-red-400 hover:text-red-700 dark:hover:text-red-300 hover:bg-red-50 dark:hover:bg-red-950/30"
                                onClick={() => revokeMutation.mutate(key.id)}
                                disabled={revokeMutation.isPending}
                              >
                                <Trash2 className="h-4 w-4 mr-1" />
                                Revoke
                              </Button>
                            )}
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

      <Dialog open={showKeyDialog} onOpenChange={setShowKeyDialog}>
        <DialogContent className="bg-white dark:bg-gray-900 border-gray-200 dark:border-gray-800">
          <DialogHeader>
            <DialogTitle className="text-gray-900 dark:text-white flex items-center gap-2">
              <Key className="h-5 w-5 text-cyan-500" />
              API Key Created
            </DialogTitle>
          </DialogHeader>
          <div className="space-y-4">
            <div className="flex items-start gap-2 p-3 rounded-lg bg-yellow-50 dark:bg-yellow-950/20 border border-yellow-200 dark:border-yellow-500/30">
              <AlertTriangle className="h-5 w-5 text-yellow-600 dark:text-yellow-400 mt-0.5 shrink-0" />
              <p className="text-sm text-yellow-800 dark:text-yellow-300">
                Copy this key now. You won't be able to see it again after closing this dialog.
              </p>
            </div>
            <div className="flex items-center gap-2">
              <Input
                readOnly
                value={rawKey}
                className="font-mono text-sm bg-gray-50 dark:bg-gray-800 border-gray-300 dark:border-gray-700 text-gray-900 dark:text-gray-100"
              />
              <Button
                variant="outline"
                size="sm"
                onClick={handleCopyKey}
                className="shrink-0 border-gray-300 dark:border-gray-700"
              >
                {copied ? <Check className="h-4 w-4 text-green-500" /> : <Copy className="h-4 w-4" />}
              </Button>
            </div>
          </div>
        </DialogContent>
      </Dialog>
    </div>
    </RoleGuard>
  );
}
