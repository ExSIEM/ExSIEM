import React, { useState } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { Textarea } from "@/components/ui/textarea";
import { useToast } from "@/hooks/use-toast";
import { Plus, Trash2, Settings2, Users, Layers } from "lucide-react";
import { apiRequest, apiJson } from "@/lib/queryClient";

// An agent group carries a PARTIAL agent-config TEMPLATE. A member agent's
// effective config = this template deep-merged with the agent's own config
// overrides (agent-specific wins). Editing a template bumps configUpdatedAt so
// every member re-pulls its effective config on its next heartbeat.
interface AgentGroup {
  id: string;
  name: string;
  description?: string | null;
  config?: Record<string, unknown> | null;
  configUpdatedAt?: string | null;
  memberCount?: number;
}

const EXAMPLE_TEMPLATE = `{
  "enableFim": true,
  "fimIntervalSecs": 600,
  "enableAutoUpgrade": true,
  "upgradeCheckSecs": 3600
}`;

/** `embedded` — rendered as a tab of a combined screen (components/layout/TabbedScreen.tsx): no page header of its own. */
export default function AgentGroupsPage({ embedded = false }: { embedded?: boolean } = {}) {
  void embedded; // this screen draws no shared page header, so there is nothing to leave out
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [isCreateOpen, setIsCreateOpen] = useState(false);
  const [createForm, setCreateForm] = useState({ name: "", description: "", config: EXAMPLE_TEMPLATE });
  const [editGroup, setEditGroup] = useState<AgentGroup | null>(null);
  const [editForm, setEditForm] = useState<{ name: string; description: string; config: string } | null>(null);

  const { data: groups = [] as AgentGroup[], isLoading, isError } = useQuery<AgentGroup[]>({
    queryKey: ["/api/agent-groups"],
  });

  const parseConfig = (text: string): Record<string, unknown> => {
    const trimmed = text.trim();
    if (!trimmed) return {};
    const parsed = JSON.parse(trimmed);
    if (parsed == null || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error("Config template must be a JSON object");
    }
    return parsed;
  };

  const createMutation = useMutation({
    mutationFn: async () => {
      const config = parseConfig(createForm.config);
      return await apiJson("/api/agent-groups", "POST", {
        name: createForm.name.trim(),
        description: createForm.description.trim() || undefined,
        config,
      });
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/agent-groups"] });
      setIsCreateOpen(false);
      setCreateForm({ name: "", description: "", config: EXAMPLE_TEMPLATE });
      toast({ title: "Group created", description: "Agent group created. Assign agents from the Agents page." });
    },
    onError: (e: any) => toast({ title: "Create failed", description: e?.message || "Could not create group", variant: "destructive" }),
  });

  const updateMutation = useMutation({
    mutationFn: async () => {
      if (!editGroup || !editForm) return;
      const config = parseConfig(editForm.config);
      return await apiJson(`/api/agent-groups/${editGroup.id}`, "PATCH", {
        name: editForm.name.trim(),
        description: editForm.description.trim() || null,
        config,
      });
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/agent-groups"] });
      setEditGroup(null);
      setEditForm(null);
      toast({ title: "Template updated", description: "Members will re-pull their effective config on the next heartbeat." });
    },
    onError: (e: any) => toast({ title: "Update failed", description: e?.message || "Could not update group", variant: "destructive" }),
  });

  const deleteMutation = useMutation({
    mutationFn: async (id: string) => await apiRequest(`/api/agent-groups/${id}`, "DELETE"),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/agent-groups"] });
      queryClient.invalidateQueries({ queryKey: ["/api/agents"] });
      toast({ title: "Group deleted", description: "Members were unassigned (agents were not deleted)." });
    },
    onError: (e: any) => toast({ title: "Delete failed", description: e?.message || "Could not delete group", variant: "destructive" }),
  });

  const openEdit = (g: AgentGroup) => {
    setEditGroup(g);
    setEditForm({
      name: g.name,
      description: g.description ?? "",
      config: JSON.stringify(g.config ?? {}, null, 2),
    });
  };

  if (isError) return <div className="text-center py-8 text-red-500">Failed to load agent groups.</div>;
  if (isLoading) return <div className="p-6">Loading agent groups...</div>;

  return (
    <RoleGuard minimum="admin" fallback="page">
      <div className="p-6 space-y-6">
        <div className="flex items-center justify-between">
          <div>
            <h1 className="text-3xl font-bold tracking-tight">Agent Groups</h1>
            <p className="text-muted-foreground">
              Shared config templates for your endpoint fleet. A member's effective config is the group
              template deep-merged with the agent's own overrides (agent-specific wins).
            </p>
          </div>
          <Dialog open={isCreateOpen} onOpenChange={setIsCreateOpen}>
            <DialogTrigger asChild>
              <Button data-testid="button-create-group">
                <Plus className="w-4 h-4 mr-2" />
                New Group
              </Button>
            </DialogTrigger>
            <DialogContent className="max-w-2xl">
              <DialogHeader>
                <DialogTitle>New Agent Group</DialogTitle>
                <DialogDescription>
                  The config template is a partial agent config (same whitelist as per-agent config). Members
                  merge it under their own overrides.
                </DialogDescription>
              </DialogHeader>
              <div className="space-y-4">
                <div>
                  <Label>Name</Label>
                  <Input value={createForm.name} placeholder="linux-servers"
                    onChange={(e) => setCreateForm({ ...createForm, name: e.target.value })} />
                </div>
                <div>
                  <Label>Description</Label>
                  <Input value={createForm.description} placeholder="Production Linux hosts"
                    onChange={(e) => setCreateForm({ ...createForm, description: e.target.value })} />
                </div>
                <div>
                  <Label>Config template (JSON)</Label>
                  <Textarea className="font-mono text-xs" rows={10} value={createForm.config}
                    onChange={(e) => setCreateForm({ ...createForm, config: e.target.value })} />
                </div>
              </div>
              <DialogFooter>
                <Button variant="outline" onClick={() => setIsCreateOpen(false)}>Cancel</Button>
                <Button disabled={!createForm.name.trim() || createMutation.isPending} onClick={() => createMutation.mutate()}>
                  {createMutation.isPending ? "Creating..." : "Create Group"}
                </Button>
              </DialogFooter>
            </DialogContent>
          </Dialog>
        </div>

        <Dialog open={!!editGroup} onOpenChange={(open) => { if (!open) { setEditGroup(null); setEditForm(null); } }}>
          <DialogContent className="max-w-2xl">
            <DialogHeader>
              <DialogTitle>Edit {editGroup?.name}</DialogTitle>
              <DialogDescription>
                Saving the template bumps its version so every member agent re-pulls its effective config.
              </DialogDescription>
            </DialogHeader>
            {editForm && (
              <div className="space-y-4">
                <div>
                  <Label>Name</Label>
                  <Input value={editForm.name} onChange={(e) => setEditForm({ ...editForm, name: e.target.value })} />
                </div>
                <div>
                  <Label>Description</Label>
                  <Input value={editForm.description} onChange={(e) => setEditForm({ ...editForm, description: e.target.value })} />
                </div>
                <div>
                  <Label>Config template (JSON)</Label>
                  <Textarea className="font-mono text-xs" rows={12} value={editForm.config}
                    onChange={(e) => setEditForm({ ...editForm, config: e.target.value })} />
                </div>
              </div>
            )}
            <DialogFooter>
              <Button variant="outline" onClick={() => { setEditGroup(null); setEditForm(null); }}>Cancel</Button>
              <Button disabled={updateMutation.isPending} onClick={() => updateMutation.mutate()}>
                {updateMutation.isPending ? "Saving..." : "Save Template"}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>

        <div className="grid gap-4">
          {groups.length === 0 ? (
            <Card>
              <CardContent className="flex flex-col items-center justify-center py-12">
                <Layers className="w-12 h-12 text-muted-foreground mb-4" />
                <h3 className="text-lg font-semibold mb-2">No Agent Groups</h3>
                <p className="text-muted-foreground text-center mb-4">
                  Create a group to push a shared config template to a set of agents at once.
                </p>
              </CardContent>
            </Card>
          ) : (
            groups.map((g) => (
              <Card key={g.id} data-testid={`card-group-${g.id}`}>
                <CardHeader>
                  <div className="flex items-center justify-between">
                    <div>
                      <CardTitle className="text-lg flex items-center gap-2">
                        <Layers className="w-4 h-4" /> {g.name}
                      </CardTitle>
                      {g.description && <CardDescription>{g.description}</CardDescription>}
                    </div>
                    <div className="flex items-center gap-2">
                      <Badge variant="secondary" className="flex items-center">
                        <Users className="w-3 h-3 mr-1" /> {g.memberCount ?? 0} {g.memberCount === 1 ? "member" : "members"}
                      </Badge>
                      <Button variant="outline" size="sm" onClick={() => openEdit(g)}>
                        <Settings2 className="w-4 h-4 mr-2" /> Edit Template
                      </Button>
                      <Button variant="destructive" size="sm" disabled={deleteMutation.isPending && deleteMutation.variables === g.id}
                        aria-label={`Delete agent group ${g.name}`}
                        onClick={() => { if (confirm(`Delete group "${g.name}"? Members will be unassigned (not deleted).`)) deleteMutation.mutate(g.id); }}>
                        <Trash2 className="w-4 h-4" />
                      </Button>
                    </div>
                  </div>
                </CardHeader>
                <CardContent>
                  <Label className="text-muted-foreground text-xs">Config template</Label>
                  <pre className="text-xs bg-muted/50 rounded p-3 mt-1 overflow-x-auto">
                    {JSON.stringify(g.config ?? {}, null, 2)}
                  </pre>
                </CardContent>
              </Card>
            ))
          )}
        </div>
      </div>
    </RoleGuard>
  );
}
