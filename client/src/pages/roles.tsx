import { useState, useEffect } from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { useForm } from "react-hook-form";
import { z } from "zod";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { Form, FormControl, FormDescription, FormField, FormItem, FormLabel, FormMessage } from "@/components/ui/form";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { Badge } from "@/components/ui/badge";
import { Checkbox } from "@/components/ui/checkbox";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Switch } from "@/components/ui/switch";
import { Label } from "@/components/ui/label";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import type { Role, User } from "@shared/schema";
import { lazyZodResolver } from "@/lib/lazyZodResolver";
import { 
  Shield, 
  Users, 
  Plus, 
  Edit, 
  Trash2, 
  Settings, 
  Key, 
  Clock, 
  FileText, 
  Smartphone,
  RefreshCw,
  AlertTriangle,
  CheckCircle,
  LogOut,
} from "lucide-react";
import { useAuth } from "@/hooks/useAuth";
import { useLocation, useSearch } from "wouter";
import SIEMNavigation from "@/components/SIEMNavigation";
import { RoleGuard } from "@/components/RoleGuard";
import UsersPanel from "@/pages/users";
import SecurityAuditLogs from "@/pages/security-audit-logs";
import { formatDateTime } from "@/lib/clock";

// Available permissions
const AVAILABLE_PERMISSIONS = [
  { id: "all", label: "All Permissions", description: "Full system access (Admin only)" },
  { id: "read_logs", label: "Read Logs", description: "View security logs and search functionality" },
  { id: "create_reports", label: "Create Reports", description: "Generate and export security reports" },
  { id: "view_insights", label: "View Insights", description: "Access AI-generated security insights" },
  { id: "manage_users", label: "Manage Users", description: "Create, edit, and delete user accounts" },
  { id: "manage_tenants", label: "Manage Tenants", description: "Manage tenant configurations" },
  { id: "manage_ai_models", label: "Manage AI Models", description: "Configure and test AI models" },
  { id: "manage_assets", label: "Manage Assets", description: "Manage network assets and inventory" },
  { id: "manage_notifications", label: "Manage Notifications", description: "Configure alert channels and rules" },
  { id: "view_audit_logs", label: "View Audit Logs", description: "Access security audit logs" },
  { id: "system_settings", label: "System Settings", description: "Modify system-wide configurations" },
];

// Loaded when the form first validates (lib/lazyZodResolver).
const loadCreateRoleSchema = () => import("@shared/schema").then(({ insertRoleSchema }) => insertRoleSchema.extend({
  permissions: z.array(z.string()).min(1, "At least one permission is required"),
}));

type CreateRoleForm = z.infer<Awaited<ReturnType<typeof loadCreateRoleSchema>>>;

/**
 * User Management — one screen for everything about who can sign in and what
 * they may do: the users, the roles, two-factor policy, sessions, and the audit
 * trail. It used to be three sidebar entries (Users, Roles, Security Audit
 * Logs), and this page carried its own weaker copies of the user list and the
 * audit list. Now the Users and Audit tabs ARE those screens, embedded.
 *
 * Each tab has an address, so old links and bookmarks land on the right tab:
 * /users, /roles, /security-audit-logs, and ?tab=mfa / ?tab=sessions.
 */
const TABS = ["users", "roles", "mfa", "sessions", "audit"] as const;
type TabId = (typeof TABS)[number];
const TAB_PATH: Record<TabId, string> = {
  users: "/users", roles: "/roles", audit: "/security-audit-logs", mfa: "/users?tab=mfa", sessions: "/users?tab=sessions",
};
export function tabForLocation(pathname: string, search: string): TabId {
  const asked = new URLSearchParams(search).get("tab");
  if (asked && (TABS as readonly string[]).includes(asked)) return asked as TabId;
  if (pathname.startsWith("/roles")) return "roles";
  if (pathname.startsWith("/security-audit-logs")) return "audit";
  return "users";
}

export default function RolesPage() {
  const [roleDialogOpen, setRoleDialogOpen] = useState(false);
  const [editingRole, setEditingRole] = useState<Role | null>(null);
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const { user: currentUser } = useAuth();
  // The open tab is read FROM the address, not held in state: a link or a
  // search-palette jump to another tab of this screen has to switch it.
  const [location, setLocation] = useLocation();
  const activeTab = tabForLocation(location, useSearch());
  const handleTabChange = (tab: string) => setLocation(TAB_PATH[tab as TabId] ?? "/users", { replace: true });

  // Roles data
  const { data: roles = [], isLoading: rolesLoading, isError: rolesError } = useQuery<Role[]>({
    queryKey: ["/api/roles"],
  });

  // Users data — the unsearched directory, for name lookups elsewhere on the page.
  const { data: users = [] } = useQuery<User[]>({
    queryKey: ["/api/users"],
  });
  // MFA status
  const { data: mfaConfig } = useQuery<any>({
    queryKey: ["/api/auth/mfa-config"],
    retry: false,
  });

  // Org-wide MFA policy (real backend: tenant `mfaRequired` + `allowBackupCodes` flags).
  const { data: mfaPolicy } = useQuery<{ mfaRequired: boolean; allowBackupCodes: boolean }>({
    queryKey: ["/api/admin/mfa-policy"],
    retry: false,
  });
  const mfaPolicyMutation = useMutation({
    mutationFn: async (patch: { mfaRequired?: boolean; allowBackupCodes?: boolean }) => apiJson("/api/admin/mfa-policy", "POST", patch),
    onSuccess: (_d, patch) => {
      queryClient.invalidateQueries({ queryKey: ["/api/admin/mfa-policy"] });
      if (patch.mfaRequired !== undefined) toast({ title: patch.mfaRequired ? "MFA is now required for all users" : "Org-wide MFA requirement disabled" });
      else if (patch.allowBackupCodes !== undefined) toast({ title: patch.allowBackupCodes ? "Backup codes allowed" : "Backup codes disabled org-wide" });
    },
    onError: (e: any) => toast({ title: "Failed to update MFA policy", description: e?.message ?? String(e), variant: "destructive" }),
  });

  // Active sessions across the tenant (real backend, admin-scoped).
  const { data: activeSessions = [], isLoading: sessionsLoading } = useQuery<any[]>({
    queryKey: ["/api/security/sessions/tenant"],
    retry: false,
  });

  // The session list caps at 1000 (lastSeenAt DESC), so the tile is counted
  // server-side; the list below still shows a page, which is correct for a list.
  const { data: sessionCount } = useQuery<{ activeSessions: number }>({
    queryKey: ["/api/security/sessions/tenant/count"],
    retry: false,
  });
  const revokeSessionMutation = useMutation({
    mutationFn: async (sessionId: string) => apiJson(`/api/security/sessions/${sessionId}/revoke`, "POST", { reason: "Terminated from Session Management" }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/security/sessions/tenant"] });
      // The Active Sessions tile reads the count under its own key.
      void queryClient.invalidateQueries({ queryKey: ["/api/security/sessions/tenant/count"] });
      toast({ title: "Session terminated" });
    },
    onError: (e: any) => toast({ title: "Could not terminate session", description: e?.message ?? String(e), variant: "destructive" }),
  });

  const refreshSessions = () => {
    queryClient.invalidateQueries({ queryKey: ["/api/security/sessions/tenant"] });
    void queryClient.invalidateQueries({ queryKey: ["/api/security/sessions/tenant/count"] });
    queryClient.invalidateQueries({ queryKey: ["/api/users"] });
  };

  // Tenant session-security policy (real backend: idle timeout, max concurrent, IP binding).
  type SessionPolicy = { idleTimeoutMinutes: number; maxConcurrentSessions: number; ipBinding: boolean };
  const { data: sessionPolicy } = useQuery<SessionPolicy>({
    queryKey: ["/api/security/session-policy"],
    retry: false,
  });
  const [idleTimeout, setIdleTimeout] = useState<number>(30);
  const [maxSessions, setMaxSessions] = useState<number>(5);
  const [ipBinding, setIpBinding] = useState<boolean>(false);
  useEffect(() => {
    if (sessionPolicy) {
      setIdleTimeout(sessionPolicy.idleTimeoutMinutes ?? 0);
      setMaxSessions(sessionPolicy.maxConcurrentSessions ?? 0);
      setIpBinding(!!sessionPolicy.ipBinding);
    }
  }, [sessionPolicy]);
  const sessionPolicyMutation = useMutation({
    mutationFn: async (p: SessionPolicy) => apiJson("/api/security/session-policy", "PUT", p),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/security/session-policy"] });
      toast({ title: "Session settings saved" });
    },
    onError: (e: any) => toast({ title: "Failed to save session settings", description: e?.message ?? String(e), variant: "destructive" }),
  });
  const userNameById = (id: string) => {
    const u = (users as User[]).find((x) => x.id === id);
    return u ? `${u.firstName ?? ""} ${u.lastName ?? ""}`.trim() || (u as any).email || id : id;
  };

  // Role form
  const roleForm = useForm<CreateRoleForm>({
    resolver: lazyZodResolver(loadCreateRoleSchema),
    defaultValues: {
      name: "",
      displayName: "",
      description: "",
      permissions: [],
      isSystemRole: false,
    },
  });

  // Role mutations
  const createRoleMutation = useMutation({
    mutationFn: async (data: CreateRoleForm) => apiJson<Role>("/api/roles", "POST", data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/roles"] });
      toast({ title: "Success", description: "Role created successfully" });
      setRoleDialogOpen(false);
      roleForm.reset();
    },
    onError: (error: any) => {
      toast({ title: "Error", description: error?.message || 'Operation failed', variant: "destructive" });
    },
  });

  const updateRoleMutation = useMutation({
    mutationFn: async ({ id, data }: { id: string; data: Partial<Role> }) =>
      apiJson<Role>(`/api/roles/${id}`, "PATCH", data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/roles"] });
      // Close and reset like the create path does: clearing editingRole alone left the
      // dialog open in "Create New Role" mode, so a second submit created a duplicate.
      setEditingRole(null);
      setRoleDialogOpen(false);
      roleForm.reset();
      toast({ title: "Success", description: "Role updated successfully" });
    },
    onError: (error: any) => {
      toast({ title: "Error", description: error?.message || 'Operation failed', variant: "destructive" });
    },
  });

  const deleteRoleMutation = useMutation({
    mutationFn: async (roleId: string) => apiJson(`/api/roles/${roleId}`, "DELETE"),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/roles"] });
      toast({ title: "Success", description: "Role deleted successfully" });
    },
    onError: (error: any) => {
      toast({ title: "Error", description: error?.message || 'Operation failed', variant: "destructive" });
    },
  });

  const onSubmitRole = (data: CreateRoleForm) => {
    if (editingRole) {
      updateRoleMutation.mutate({ id: editingRole.id, data });
    } else {
      createRoleMutation.mutate(data);
    }
  };

  const handleEditRole = (role: Role) => {
    setEditingRole(role);
    roleForm.reset({
      name: role.name,
      displayName: role.displayName,
      description: role.description || "",
      permissions: Array.isArray(role.permissions) ? role.permissions : [],
      isSystemRole: role.isSystemRole,
    });
    setRoleDialogOpen(true);
  };

  const handleDeleteRole = (roleId: string) => {
    if (confirm("Are you sure you want to delete this role?")) {
      deleteRoleMutation.mutate(roleId);
    }
  };

  const getPermissionLabel = (permission: string) => {
    const perm = AVAILABLE_PERMISSIONS.find(p => p.id === permission);
    return perm ? perm.label : permission;
  };

  // Check admin access (superadmin is a superset of admin)
  if (currentUser && !['admin', 'superadmin'].includes((currentUser as any).role)) {
    return (
      <div className="flex min-h-[60vh] items-center justify-center">
        <Card className="max-w-md w-full">
          <CardHeader>
            <CardTitle className="text-red-600">Access Denied</CardTitle>
            <CardDescription>You need administrator privileges to access this page.</CardDescription>
          </CardHeader>
          <CardContent>
            <Button onClick={() => setLocation("/")} className="w-full">Return Home</Button>
          </CardContent>
        </Card>
      </div>
    );
  }

  return (
    <RoleGuard minimum="admin" fallback="page">
    <div>
      <SIEMNavigation 
        title="User Management" 
        icon={Shield}
        backTo="/"
      />

      <div className="container mx-auto py-6 px-4">
        <Tabs value={activeTab} onValueChange={handleTabChange} className="space-y-6">
          <TabsList className="grid w-full grid-cols-5 lg:w-auto lg:inline-flex">
            <TabsTrigger value="users" className="flex items-center gap-2" data-testid="tab-users">
              <Users className="h-4 w-4" />
              <span className="hidden sm:inline">Users</span>
            </TabsTrigger>
            <TabsTrigger value="roles" className="flex items-center gap-2" data-testid="tab-roles">
              <Shield className="h-4 w-4" />
              <span className="hidden sm:inline">Roles</span>
            </TabsTrigger>
            <TabsTrigger value="mfa" className="flex items-center gap-2" data-testid="tab-mfa">
              <Smartphone className="h-4 w-4" />
              <span className="hidden sm:inline">Two-factor</span>
            </TabsTrigger>
            <TabsTrigger value="sessions" className="flex items-center gap-2" data-testid="tab-sessions">
              <Clock className="h-4 w-4" />
              <span className="hidden sm:inline">Sessions</span>
            </TabsTrigger>
            <TabsTrigger value="audit" className="flex items-center gap-2" data-testid="tab-audit">
              <FileText className="h-4 w-4" />
              <span className="hidden sm:inline">Audit</span>
            </TabsTrigger>
          </TabsList>

          {/* Roles Tab */}
          <TabsContent value="roles" className="space-y-4">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="text-2xl font-bold">Role Management</h2>
                <p className="text-muted-foreground">Define custom roles with specific permissions</p>
              </div>
              <Dialog open={roleDialogOpen} onOpenChange={(open) => { setRoleDialogOpen(open); if (!open) { setEditingRole(null); roleForm.reset(); } }}>
                <DialogTrigger asChild>
                  <Button data-testid="button-create-role">
                    <Plus className="h-4 w-4 mr-2" />
                    Create Role
                  </Button>
                </DialogTrigger>
                <DialogContent className="max-w-2xl max-h-[80vh] overflow-y-auto">
                  <DialogHeader>
                    <DialogTitle>{editingRole ? "Edit Role" : "Create New Role"}</DialogTitle>
                    <DialogDescription>Define role permissions for your security team.</DialogDescription>
                  </DialogHeader>
                  <Form {...roleForm}>
                    <form onSubmit={roleForm.handleSubmit(onSubmitRole)} className="space-y-6">
                      <div className="grid grid-cols-2 gap-4">
                        <FormField
                          control={roleForm.control}
                          name="name"
                          render={({ field }) => (
                            <FormItem>
                              <FormLabel>Role Name</FormLabel>
                              <FormControl>
                                <Input placeholder="security_admin" {...field} disabled={editingRole?.isSystemRole ?? false} data-testid="input-role-name" />
                              </FormControl>
                              <FormDescription>Unique identifier (lowercase, no spaces)</FormDescription>
                              <FormMessage />
                            </FormItem>
                          )}
                        />
                        <FormField
                          control={roleForm.control}
                          name="displayName"
                          render={({ field }) => (
                            <FormItem>
                              <FormLabel>Display Name</FormLabel>
                              <FormControl>
                                <Input placeholder="Security Administrator" {...field} data-testid="input-role-display-name" />
                              </FormControl>
                              <FormDescription>Human-readable name</FormDescription>
                              <FormMessage />
                            </FormItem>
                          )}
                        />
                      </div>
                      <FormField
                        control={roleForm.control}
                        name="description"
                        render={({ field }) => (
                          <FormItem>
                            <FormLabel>Description</FormLabel>
                            <FormControl>
                              <Textarea placeholder="Describe the role..." className="resize-none" {...field} value={field.value ?? ""} data-testid="input-role-description" />
                            </FormControl>
                            <FormMessage />
                          </FormItem>
                        )}
                      />
                      <FormField
                        control={roleForm.control}
                        name="permissions"
                        render={() => (
                          <FormItem>
                            <div className="mb-4">
                              <FormLabel className="text-base">Permissions</FormLabel>
                              <FormDescription>Select permissions for this role.</FormDescription>
                            </div>
                            <div className="grid grid-cols-1 gap-3">
                              {AVAILABLE_PERMISSIONS.map((permission) => (
                                <FormField
                                  key={permission.id}
                                  control={roleForm.control}
                                  name="permissions"
                                  render={({ field }) => (
                                    <FormItem className="flex flex-row items-start space-x-3 space-y-0 rounded-md border p-3">
                                      <FormControl>
                                        <Checkbox
                                          checked={field.value?.includes(permission.id)}
                                          onCheckedChange={(checked) => {
                                            return checked
                                              ? field.onChange([...field.value, permission.id])
                                              : field.onChange(field.value?.filter((v) => v !== permission.id));
                                          }}
                                          disabled={(editingRole?.isSystemRole ?? false) && permission.id === "all"}
                                          data-testid={`checkbox-permission-${permission.id}`}
                                        />
                                      </FormControl>
                                      <div className="space-y-1 leading-none">
                                        <FormLabel className="font-medium">{permission.label}</FormLabel>
                                        <FormDescription className="text-xs">{permission.description}</FormDescription>
                                      </div>
                                    </FormItem>
                                  )}
                                />
                              ))}
                            </div>
                            <FormMessage />
                          </FormItem>
                        )}
                      />
                      <div className="flex justify-end space-x-2">
                        <Button type="button" variant="outline" onClick={() => { setRoleDialogOpen(false); setEditingRole(null); roleForm.reset(); }}>
                          Cancel
                        </Button>
                        <Button type="submit" disabled={createRoleMutation.isPending || updateRoleMutation.isPending} data-testid="button-submit-role">
                          {editingRole ? "Update Role" : "Create Role"}
                        </Button>
                      </div>
                    </form>
                  </Form>
                </DialogContent>
              </Dialog>
            </div>

            {rolesError ? (
              <div className="text-center py-8 text-red-500">
                <p>Failed to load roles. Please refresh the page.</p>
              </div>
            ) : rolesLoading ? (
              <div className="grid gap-4">
                {[...Array(3)].map((_, i) => (
                  <Card key={i} className="animate-pulse">
                    <CardHeader className="h-24 bg-muted"></CardHeader>
                  </Card>
                ))}
              </div>
            ) : (
              <div className="grid gap-4">
                {roles.map((role) => (
                  <Card key={role.id} data-testid={`card-role-${role.id}`}>
                    <CardHeader>
                      <div className="flex items-center justify-between">
                        <div className="space-y-1">
                          <div className="flex items-center space-x-2">
                            <CardTitle className="flex items-center space-x-2">
                              <Shield className="h-5 w-5" />
                              <span>{role.displayName}</span>
                            </CardTitle>
                            {role.isSystemRole && <Badge variant="secondary">System Role</Badge>}
                          </div>
                          <CardDescription>{role.description}</CardDescription>
                        </div>
                        <div className="flex space-x-2">
                          <Button variant="outline" size="sm" onClick={() => handleEditRole(role)} data-testid={`button-edit-role-${role.id}`} aria-label={`Edit role ${role.displayName}`} title={`Edit role ${role.displayName}`}>
                            <Edit className="h-4 w-4" />
                          </Button>
                          {!role.isSystemRole && (
                            <Button variant="outline" size="sm" onClick={() => handleDeleteRole(role.id)} disabled={deleteRoleMutation.isPending && deleteRoleMutation.variables === role.id} data-testid={`button-delete-role-${role.id}`} aria-label={`Delete role ${role.displayName}`} title={`Delete role ${role.displayName}`}>
                              <Trash2 className="h-4 w-4" />
                            </Button>
                          )}
                        </div>
                      </div>
                    </CardHeader>
                    <CardContent>
                      <div className="flex flex-wrap gap-2">
                        {Array.isArray(role.permissions) && role.permissions.map((permission) => (
                          <Badge key={permission} variant="outline">{getPermissionLabel(permission)}</Badge>
                        ))}
                      </div>
                    </CardContent>
                  </Card>
                ))}
                {roles.length === 0 && (
                  <Card>
                    <CardContent className="flex flex-col items-center justify-center py-16">
                      <Settings className="h-12 w-12 text-muted-foreground mb-4" />
                      <h3 className="text-lg font-semibold mb-2">No Custom Roles</h3>
                      <p className="text-muted-foreground text-center mb-4">Create custom roles to define specific permissions.</p>
                      <Button onClick={() => setRoleDialogOpen(true)}>
                        <Plus className="h-4 w-4 mr-2" />
                        Create Your First Role
                      </Button>
                    </CardContent>
                  </Card>
                )}
              </div>
            )}
          </TabsContent>

          {/* Users Tab */}
          {/* Users — the one user list (client/src/pages/users.tsx), not a second copy of it. */}
          <TabsContent value="users" className="space-y-4">
            <UsersPanel embedded />
          </TabsContent>

          <TabsContent value="mfa" className="space-y-4">
            <div>
              <h2 className="text-2xl font-bold">Multi-Factor Authentication</h2>
              <p className="text-muted-foreground">Configure enterprise MFA settings for your organization</p>
            </div>

            <div className="grid gap-6 md:grid-cols-2">
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Smartphone className="h-5 w-5" />
                    TOTP Authenticator
                  </CardTitle>
                  <CardDescription>Time-based one-time passwords via authenticator apps</CardDescription>
                </CardHeader>
                <CardContent className="space-y-4">
                  <div className="flex items-center justify-between">
                    <span>Enabled for all users</span>
                    <Switch defaultChecked disabled title="TOTP is enrolled per-user via Configure TOTP Settings" data-testid="switch-totp-enabled" />
                  </div>
                  <Button variant="outline" className="w-full" onClick={() => setLocation('/mfa-setup')} data-testid="button-configure-totp">
                    <Settings className="h-4 w-4 mr-2" />
                    Configure TOTP Settings
                  </Button>
                </CardContent>
              </Card>

              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Key className="h-5 w-5" />
                    Okta Integration
                  </CardTitle>
                  <CardDescription>Enterprise SSO with Okta MFA</CardDescription>
                </CardHeader>
                <CardContent className="space-y-4">
                  <div className="flex items-center justify-between">
                    <span>Status</span>
                    <Badge variant="outline" className="text-amber-600">
                      <AlertTriangle className="h-3 w-3 mr-1" />
                      Not Configured
                    </Badge>
                  </div>
                  <Button variant="outline" className="w-full" onClick={() => setLocation('/sso-config?provider=okta')} data-testid="button-configure-okta">
                    <Settings className="h-4 w-4 mr-2" />
                    Configure Okta
                  </Button>
                </CardContent>
              </Card>

              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Shield className="h-5 w-5" />
                    Cisco Duo
                  </CardTitle>
                  <CardDescription>Duo Security push notifications and codes</CardDescription>
                </CardHeader>
                <CardContent className="space-y-4">
                  <div className="flex items-center justify-between">
                    <span>Status</span>
                    <Badge variant="outline" className="text-amber-600">
                      <AlertTriangle className="h-3 w-3 mr-1" />
                      Not Configured
                    </Badge>
                  </div>
                  <Button variant="outline" className="w-full" onClick={() => setLocation('/sso-config?provider=duo')} data-testid="button-configure-duo">
                    <Settings className="h-4 w-4 mr-2" />
                    Configure Duo
                  </Button>
                </CardContent>
              </Card>

              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Key className="h-5 w-5" />
                    Microsoft Azure AD
                  </CardTitle>
                  <CardDescription>Azure Active Directory with conditional access</CardDescription>
                </CardHeader>
                <CardContent className="space-y-4">
                  <div className="flex items-center justify-between">
                    <span>Status</span>
                    <Badge variant="outline" className="text-amber-600">
                      <AlertTriangle className="h-3 w-3 mr-1" />
                      Not Configured
                    </Badge>
                  </div>
                  <Button variant="outline" className="w-full" onClick={() => setLocation('/sso-config?provider=azure')} data-testid="button-configure-azure">
                    <Settings className="h-4 w-4 mr-2" />
                    Configure Azure AD
                  </Button>
                </CardContent>
              </Card>
            </div>

            <Card>
              <CardHeader>
                <CardTitle>MFA Policy Settings</CardTitle>
                <CardDescription>Configure organization-wide MFA requirements</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="flex items-center justify-between py-2 border-b">
                  <div>
                    <p className="font-medium">Require MFA for all administrators</p>
                    <p className="text-sm text-muted-foreground">Admins must use MFA to access the platform</p>
                  </div>
                  <Switch checked={!!mfaPolicy?.mfaRequired} disabled title="Reflects the org-wide MFA requirement below" data-testid="switch-mfa-admins" />
                </div>
                <div className="flex items-center justify-between py-2 border-b">
                  <div>
                    <p className="font-medium">Require MFA for all users</p>
                    <p className="text-sm text-muted-foreground">All users must enable MFA on their accounts</p>
                  </div>
                  <Switch checked={!!mfaPolicy?.mfaRequired} onCheckedChange={(v) => mfaPolicyMutation.mutate({ mfaRequired: v })} disabled={mfaPolicyMutation.isPending} data-testid="switch-mfa-all-users" />
                </div>
                <div className="flex items-center justify-between py-2">
                  <div>
                    <p className="font-medium">Allow backup codes</p>
                    <p className="text-sm text-muted-foreground">Users can generate one-time backup codes</p>
                  </div>
                  <Switch checked={mfaPolicy?.allowBackupCodes !== false} onCheckedChange={(v) => mfaPolicyMutation.mutate({ allowBackupCodes: v })} disabled={mfaPolicyMutation.isPending} data-testid="switch-backup-codes" />
                </div>
              </CardContent>
            </Card>
          </TabsContent>

          {/* Sessions Tab */}
          <TabsContent value="sessions" className="space-y-4">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="text-2xl font-bold">Session Management</h2>
                <p className="text-muted-foreground">Monitor and manage active user sessions</p>
              </div>
              <Button variant="outline" onClick={refreshSessions} data-testid="button-refresh-sessions">
                <RefreshCw className="h-4 w-4 mr-2" />
                Refresh
              </Button>
            </div>

            <div className="grid gap-4 md:grid-cols-3">
              <Card>
                <CardHeader className="pb-2">
                  <CardTitle className="text-sm font-medium text-muted-foreground">Active Sessions</CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="text-3xl font-bold">{sessionCount?.activeSessions ?? "—"}</div>
                </CardContent>
              </Card>
              <Card>
                <CardHeader className="pb-2">
                  <CardTitle className="text-sm font-medium text-muted-foreground">Session Timeout</CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="text-3xl font-bold">30 min</div>
                </CardContent>
              </Card>
              <Card>
                <CardHeader className="pb-2">
                  <CardTitle className="text-sm font-medium text-muted-foreground">Max Sessions per User</CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="text-3xl font-bold">5</div>
                </CardContent>
              </Card>
            </div>

            <Card>
              <CardHeader>
                <CardTitle>Active Sessions</CardTitle>
                <CardDescription>Currently active user sessions across the platform</CardDescription>
              </CardHeader>
              <CardContent className="p-0">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>User</TableHead>
                      <TableHead>IP Address</TableHead>
                      <TableHead>Started</TableHead>
                      <TableHead>Last Activity</TableHead>
                      <TableHead className="text-right">Actions</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {sessionsLoading ? (
                      <TableRow><TableCell colSpan={5} className="text-center text-muted-foreground py-6">Loading sessions…</TableCell></TableRow>
                    ) : (activeSessions as any[]).length === 0 ? (
                      <TableRow><TableCell colSpan={5} className="text-center text-muted-foreground py-6" data-testid="text-no-sessions">No active sessions</TableCell></TableRow>
                    ) : (activeSessions as any[]).map((session) => (
                      <TableRow key={session.id} data-testid={`row-session-${session.id}`}>
                        <TableCell className="font-medium">
                          <div className="flex items-center gap-2">
                            <div className="h-8 w-8 rounded-full bg-green-100 dark:bg-green-900/20 flex items-center justify-center">
                              <CheckCircle className="h-4 w-4 text-green-600" />
                            </div>
                            {userNameById(session.userId)}
                          </div>
                        </TableCell>
                        <TableCell>{session.ipAddress || "—"}</TableCell>
                        <TableCell>{formatDateTime(session.createdAt, "N/A")}</TableCell>
                        <TableCell>{session.lastSeenAt && !isNaN(new Date(session.lastSeenAt).getTime()) ? `${Math.floor((Date.now() - new Date(session.lastSeenAt).getTime()) / 60000)} min ago` : "N/A"}</TableCell>
                        <TableCell className="text-right">
                          <Button variant="ghost" size="sm" className="text-destructive" disabled={revokeSessionMutation.isPending && revokeSessionMutation.variables === session.sessionId} onClick={() => revokeSessionMutation.mutate(session.sessionId)} data-testid={`button-terminate-session-${session.id}`}>
                            <LogOut className="h-4 w-4 mr-1" />
                            Terminate
                          </Button>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle>Session Settings</CardTitle>
                <CardDescription>Configure session security policies</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="grid grid-cols-2 gap-4">
                  <div>
                    <Label>Session Timeout (minutes)</Label>
                    <Input type="number" min={0} max={1440} value={idleTimeout}
                      onChange={(e) => setIdleTimeout(Math.max(0, Math.min(1440, parseInt(e.target.value, 10) || 0)))}
                      className="mt-1" data-testid="input-session-timeout" />
                    <p className="text-xs text-muted-foreground mt-1">0 = no idle timeout</p>
                  </div>
                  <div>
                    <Label>Max Concurrent Sessions</Label>
                    <Input type="number" min={0} max={100} value={maxSessions}
                      onChange={(e) => setMaxSessions(Math.max(0, Math.min(100, parseInt(e.target.value, 10) || 0)))}
                      className="mt-1" data-testid="input-max-sessions" />
                    <p className="text-xs text-muted-foreground mt-1">0 = unlimited</p>
                  </div>
                </div>
                <div className="flex items-center justify-between py-2 border-t">
                  <div>
                    <p className="font-medium">Enforce session IP binding</p>
                    <p className="text-sm text-muted-foreground">Sessions are locked to the originating IP</p>
                  </div>
                  <Switch checked={ipBinding} onCheckedChange={setIpBinding} data-testid="switch-ip-binding" />
                </div>
                <Button className="w-full" data-testid="button-save-session-settings"
                  disabled={sessionPolicyMutation.isPending}
                  onClick={() => sessionPolicyMutation.mutate({ idleTimeoutMinutes: idleTimeout, maxConcurrentSessions: maxSessions, ipBinding })}>
                  {sessionPolicyMutation.isPending ? "Saving…" : "Save Session Settings"}
                </Button>
              </CardContent>
            </Card>
          </TabsContent>

          {/* Audit Tab */}
          {/* Audit — the security audit log itself (client/src/pages/security-audit-logs.tsx). */}
          <TabsContent value="audit" className="space-y-4">
            <SecurityAuditLogs embedded />
          </TabsContent>
        </Tabs>
      </div>
    </div>
    </RoleGuard>
  );
}
