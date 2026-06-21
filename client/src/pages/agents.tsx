import React, { useState } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { useToast } from "@/hooks/use-toast";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { Form, FormControl, FormDescription, FormField, FormItem, FormLabel, FormMessage } from "@/components/ui/form";
import { insertAgentSchema, type InsertAgent, type Agent } from "@shared/schema";
import { Plus, Settings2, Shield, Trash2, Eye, EyeOff, Copy, Activity } from "lucide-react";
import { apiRequest } from "@/lib/queryClient";

export default function AgentsPage() {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [isCreateDialogOpen, setIsCreateDialogOpen] = useState(false);
  const [selectedAgent, setSelectedAgent] = useState<Agent | null>(null);
  const [showApiKey, setShowApiKey] = useState<string | null>(null);

  const { data: agents = [] as Agent[], isLoading, isError: agentsError } = useQuery<Agent[]>({
    queryKey: ["/api/agents"],
  });

  const form = useForm<InsertAgent>({
    resolver: zodResolver(insertAgentSchema),
    defaultValues: {
      name: "",
      type: "fluentbit",
      description: "",
      hostname: "",
      ipAddress: "",
      operatingSystem: "",
      agentVersion: "",
      logSources: [],
      tags: [],
      status: "active",
    },
  });

  const createAgentMutation = useMutation({
    mutationFn: async (agent: InsertAgent) => {
      return await apiRequest('/api/agents', 'POST', agent);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['/api/agents'] });
      setIsCreateDialogOpen(false);
      form.reset();
      toast({
        title: "Agent Created",
        description: "The agent has been successfully created with a secure API key.",
      });
    },
    onError: (error: any) => {
      toast({
        title: "Error",
        description: error.message || "Failed to create agent",
        variant: "destructive",
      });
    },
  });

  const revokeAgentMutation = useMutation({
    mutationFn: async (agentId: string) => {
      return await apiRequest(`/api/agents/${agentId}/revoke`, 'POST');
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['/api/agents'] });
      toast({
        title: "Agent Revoked",
        description: "The agent's access has been revoked and it can no longer send logs.",
      });
    },
    onError: (error: any) => {
      toast({
        title: "Error",
        description: error.message || "Failed to revoke agent",
        variant: "destructive",
      });
    },
  });

  const onSubmit = (data: InsertAgent) => {
    createAgentMutation.mutate(data);
  };

  const copyToClipboard = (text: string, label: string) => {
    navigator.clipboard.writeText(text);
    toast({
      title: "Copied to Clipboard",
      description: `${label} has been copied to your clipboard.`,
    });
  };

  const getStatusColor = (status: string) => {
    switch (status) {
      case 'active': return 'bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-200';
      case 'inactive': return 'bg-yellow-100 text-yellow-800 dark:bg-yellow-900 dark:text-yellow-200';
      case 'revoked': return 'bg-red-100 text-red-800 dark:bg-red-900 dark:text-red-200';
      case 'suspended': return 'bg-gray-100 text-gray-800 dark:bg-gray-900 dark:text-gray-200';
      default: return 'bg-gray-100 text-gray-800 dark:text-gray-200';
    }
  };

  const getAgentTypeIcon = (type: string) => {
    switch (type) {
      case 'fluentbit': return '🚀';
      case 'bindplane': return '📡';
      case 'opentelemetry': return '🛰️';
      case 'syslog': return '📋';
      case 'custom': return '🔧';
      default: return '📊';
    }
  };

  if (agentsError) {
    return (
      <div className="text-center py-8 text-red-500">
        <p>Failed to load agents. Please refresh the page.</p>
      </div>
    );
  }

  if (isLoading) {
    return <div className="p-6">Loading agents...</div>;
  }

  return (
    <RoleGuard minimum="admin" fallback="page">
      <div className="p-6 space-y-6">
        <div className="flex items-center justify-between">
          <div>
            <h1 className="text-3xl font-bold tracking-tight">Agent Management</h1>
            <p className="text-muted-foreground">
              Securely manage log collection agents with API key authentication
            </p>
          </div>
        
          <Dialog open={isCreateDialogOpen} onOpenChange={setIsCreateDialogOpen}>
            <DialogTrigger asChild>
              <Button data-testid="button-create-agent">
                <Plus className="w-4 h-4 mr-2" />
                Register Agent
              </Button>
            </DialogTrigger>
            <DialogContent className="max-w-2xl">
              <DialogHeader>
                <DialogTitle>Register New Agent</DialogTitle>
                <DialogDescription>
                  Create a new log collection agent with secure API key authentication.
                </DialogDescription>
              </DialogHeader>
            
              <Form {...form}>
                <form onSubmit={form.handleSubmit(onSubmit)} className="space-y-6">
                  <div className="grid grid-cols-2 gap-4">
                    <FormField
                      control={form.control}
                      name="name"
                      render={({ field }) => (
                        <FormItem>
                          <FormLabel>Agent Name</FormLabel>
                          <FormControl>
                            <Input placeholder="web-server-logs" {...field} />
                          </FormControl>
                          <FormMessage />
                        </FormItem>
                      )}
                    />

                    <FormField
                      control={form.control}
                      name="type"
                      render={({ field }) => (
                        <FormItem>
                          <FormLabel>Agent Type</FormLabel>
                          <Select onValueChange={field.onChange} defaultValue={field.value}>
                            <FormControl>
                              <SelectTrigger>
                                <SelectValue />
                              </SelectTrigger>
                            </FormControl>
                            <SelectContent>
                              <SelectItem value="fluentbit">Fluent Bit</SelectItem>
                              <SelectItem value="bindplane">BindPlane</SelectItem>
                              <SelectItem value="opentelemetry">OpenTelemetry</SelectItem>
                              <SelectItem value="syslog">Syslog</SelectItem>
                              <SelectItem value="custom">Custom</SelectItem>
                            </SelectContent>
                          </Select>
                          <FormMessage />
                        </FormItem>
                      )}
                    />
                  </div>

                  <FormField
                    control={form.control}
                    name="description"
                    render={({ field }) => (
                      <FormItem>
                        <FormLabel>Description</FormLabel>
                        <FormControl>
                          <Textarea 
                            placeholder="Collects web server access logs and error logs from nginx..."
                            {...field}
                            value={field.value ?? ''}
                          />
                        </FormControl>
                        <FormMessage />
                      </FormItem>
                    )}
                  />

                  <div className="grid grid-cols-2 gap-4">
                    <FormField
                      control={form.control}
                      name="hostname"
                      render={({ field }) => (
                        <FormItem>
                          <FormLabel>Hostname</FormLabel>
                          <FormControl>
                            <Input placeholder="web-01.company.com" {...field} value={field.value || ""} />
                          </FormControl>
                          <FormMessage />
                        </FormItem>
                      )}
                    />

                    <FormField
                      control={form.control}
                      name="operatingSystem"
                      render={({ field }) => (
                        <FormItem>
                          <FormLabel>Operating System</FormLabel>
                          <FormControl>
                            <Input placeholder="Ubuntu 24.04" {...field} value={field.value || ""} />
                          </FormControl>
                          <FormMessage />
                        </FormItem>
                      )}
                    />
                  </div>

                  <DialogFooter>
                    <Button
                      type="button"
                      variant="outline"
                      onClick={() => setIsCreateDialogOpen(false)}
                    >
                      Cancel
                    </Button>
                    <Button type="submit" disabled={createAgentMutation.isPending}>
                      {createAgentMutation.isPending ? "Creating..." : "Create Agent"}
                    </Button>
                  </DialogFooter>
                </form>
              </Form>
            </DialogContent>
          </Dialog>
        </div>

        <div className="grid gap-6">
          {agents.length === 0 ? (
            <Card>
              <CardContent className="flex flex-col items-center justify-center py-12">
                <Shield className="w-12 h-12 text-muted-foreground mb-4" />
                <h3 className="text-lg font-semibold mb-2">No Agents Registered</h3>
                <p className="text-muted-foreground text-center mb-4">
                  Get started by registering your first log collection agent with secure API key authentication.
                </p>
                <Dialog open={isCreateDialogOpen} onOpenChange={setIsCreateDialogOpen}>
                  <DialogTrigger asChild>
                    <Button>
                      <Plus className="w-4 h-4 mr-2" />
                      Register First Agent
                    </Button>
                  </DialogTrigger>
                </Dialog>
              </CardContent>
            </Card>
          ) : (
            agents.map((agent: Agent) => (
              <Card key={agent.id} data-testid={`card-agent-${agent.id}`}>
                <CardHeader>
                  <div className="flex items-center justify-between">
                    <div className="flex items-center space-x-3">
                      <span className="text-2xl">{getAgentTypeIcon(agent.type)}</span>
                      <div>
                        <CardTitle className="text-lg">{agent.name}</CardTitle>
                        <CardDescription>
                          {((agent.type || 'unknown').charAt(0).toUpperCase() + (agent.type || 'unknown').slice(1))} Agent
                        </CardDescription>
                      </div>
                    </div>
                    <div className="flex items-center space-x-2">
                      <Badge className={getStatusColor(agent.status)}>
                        {(agent.status || 'unknown').toUpperCase()}
                      </Badge>
                      {agent.lastSeen && !isNaN(new Date(agent.lastSeen).getTime()) && (
                        <Badge variant="outline" className="flex items-center">
                          <Activity className="w-3 h-3 mr-1" />
                          {new Date(agent.lastSeen).toLocaleDateString()}
                        </Badge>
                      )}
                    </div>
                  </div>
                </CardHeader>

                <CardContent className="space-y-4">
                  {agent.description && (
                    <p className="text-muted-foreground">{agent.description}</p>
                  )}

                  <div className="grid grid-cols-2 gap-4 text-sm">
                    {agent.hostname && (
                      <div>
                        <Label className="text-muted-foreground">Hostname</Label>
                        <p className="font-medium">{agent.hostname}</p>
                      </div>
                    )}
                    {agent.operatingSystem && (
                      <div>
                        <Label className="text-muted-foreground">OS</Label>
                        <p className="font-medium">{agent.operatingSystem}</p>
                      </div>
                    )}
                    {agent.lastIpAddress && (
                      <div>
                        <Label className="text-muted-foreground">Last IP</Label>
                        <p className="font-medium">{agent.lastIpAddress}</p>
                      </div>
                    )}
                    <div>
                      <Label className="text-muted-foreground">Created</Label>
                      <p className="font-medium">{agent.createdAt && !isNaN(new Date(agent.createdAt).getTime()) ? new Date(agent.createdAt).toLocaleDateString() : 'Unknown'}</p>
                    </div>
                  </div>

                  <div className="border rounded-lg p-4 bg-muted/50">
                    <div className="flex items-center justify-between mb-2">
                      <Label className="text-sm font-medium">API Key</Label>
                      <div className="flex items-center space-x-2">
                        <Button
                          variant="ghost"
                          size="sm"
                          onClick={() => setShowApiKey(showApiKey === agent.id ? null : agent.id)}
                        >
                          {showApiKey === agent.id ? (
                            <EyeOff className="w-4 h-4" />
                          ) : (
                            <Eye className="w-4 h-4" />
                          )}
                        </Button>
                        <Button
                          variant="ghost"
                          size="sm"
                          onClick={() => copyToClipboard(agent.apiKey, "API Key")}
                        >
                          <Copy className="w-4 h-4" />
                        </Button>
                      </div>
                    </div>
                    <code className="text-xs bg-background p-2 rounded block">
                      {showApiKey === agent.id ? agent.apiKey : '•'.repeat(20)}
                    </code>
                  </div>

                  {agent.type === 'fluentbit' && (
                    <div className="border rounded-lg p-4 bg-blue-50 dark:bg-blue-950">
                      <Label className="text-sm font-medium mb-2 block">Fluent Bit Configuration</Label>
                      <code className="text-xs bg-background p-3 rounded block whitespace-pre">
  {`[OUTPUT]
      Name        http
      Match       *
      Host        your-exsiem-host.com
      Port        443
      URI         /api/agents/logs
      Format      json
      Header      Authorization Bearer ${showApiKey === agent.id ? agent.apiKey : 'YOUR_API_KEY'}
      tls         on
      tls.verify  on`}
                      </code>
                    </div>
                  )}

                  {agent.type === 'opentelemetry' && (
                    <div className="border rounded-lg p-4 bg-blue-50 dark:bg-blue-950">
                      <Label className="text-sm font-medium mb-2 block">OpenTelemetry Collector Configuration</Label>
                      <code className="text-xs bg-background p-3 rounded block whitespace-pre overflow-x-auto">
  {`receivers:
  filelog:
    include: [ /var/log/*.log ]

exporters:
  otlphttp/exsiem:
    logs_endpoint: https://your-exsiem-host.com/api/agents/logs
    encoding: json
    headers:
      Authorization: "Bearer ${showApiKey === agent.id ? agent.apiKey : 'YOUR_API_KEY'}"
    tls:
      insecure: false

service:
  pipelines:
    logs:
      receivers: [ filelog ]
      exporters: [ otlphttp/exsiem ]`}
                      </code>
                      <p className="text-xs text-muted-foreground mt-2">
                        Ships logs to ExSIEM as OTLP/JSON — they're auto-parsed by the OpenTelemetry log parser.
                      </p>
                    </div>
                  )}

                  <div className="flex items-center justify-between pt-4 border-t">
                    <div className="flex items-center space-x-2">
                      <Button variant="outline" size="sm">
                        <Settings2 className="w-4 h-4 mr-2" />
                        Configure
                      </Button>
                      <Button variant="outline" size="sm">
                        <Activity className="w-4 h-4 mr-2" />
                        View Activity
                      </Button>
                    </div>

                    {agent.status === 'active' && (
                      <Button
                        variant="destructive"
                        size="sm"
                        onClick={() => revokeAgentMutation.mutate(agent.id)}
                        disabled={revokeAgentMutation.isPending}
                        data-testid={`button-revoke-${agent.id}`}
                      >
                        <Trash2 className="w-4 h-4 mr-2" />
                        Revoke Access
                      </Button>
                    )}
                  </div>
                </CardContent>
              </Card>
            ))
          )}
        </div>
      </div>
    </RoleGuard>
  );
}