import { useState, useEffect } from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { zodResolver } from "@hookform/resolvers/zod";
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
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle } from "@/components/ui/alert-dialog";
import { Switch } from "@/components/ui/switch";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Label } from "@/components/ui/label";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import { insertRoleSchema, insertUserSchema, type Role, type User } from "@shared/schema";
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
  UserPlus,
  Search,
  Mail,
  RefreshCw,
  AlertTriangle,
  CheckCircle,
  XCircle,
  LogOut,
  History
} from "lucide-react";
import { useAuth } from "@/hooks/useAuth";
import { isUnauthorizedError } from "@/lib/authUtils";
import { useLocation } from "wouter";
import SIEMNavigation from "@/components/SIEMNavigation";
import { RoleGuard } from "@/components/RoleGuard";
import { toCsv } from "@/lib/csv";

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

const createRoleSchema = insertRoleSchema.extend({
  permissions: z.array(z.string()).min(1, "At least one permission is required"),
});

const createUserSchema = insertUserSchema.extend({
  email: z.string().email("Valid email is required"),
  firstName: z.string().min(1, "First name is required"),
  lastName: z.string().min(1, "Last name is required"),
  // Match the full assignable role set (users.tsx / useRole) — the old
  // ["admin","analyst"] enum failed zodResolver when editing a viewer or
  // content_developer user, so a plain edit silently did nothing.
  role: z.enum(["admin", "content_developer", "analyst", "viewer"])
});

type CreateRoleForm = z.infer<typeof createRoleSchema>;
type CreateUserForm = z.infer<typeof createUserSchema>;

export default function RolesPage() {
  const [activeTab, setActiveTab] = useState("roles");
  const [roleDialogOpen, setRoleDialogOpen] = useState(false);
  const [userDialogOpen, setUserDialogOpen] = useState(false);
  const [editingRole, setEditingRole] = useState<Role | null>(null);
  const [editingUser, setEditingUser] = useState<User | null>(null);
  const [deletingUser, setDeletingUser] = useState<User | null>(null);
  const [searchTerm, setSearchTerm] = useState("");
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const { user: currentUser } = useAuth();
  const [, setLocation] = useLocation();

  // Check for URL params to set initial tab
  useEffect(() => {
    const urlParams = new URLSearchParams(window.location.search);
    const tab = urlParams.get('tab');
    if (tab && ['roles', 'users', 'mfa', 'sessions', 'audit'].includes(tab)) {
      setActiveTab(tab);
    }
  }, []);

  // Update URL when tab changes
  const handleTabChange = (tab: string) => {
    setActiveTab(tab);
    const urlParams = new URLSearchParams(window.location.search);
    urlParams.set('tab', tab);
    window.history.replaceState(null, '', `${window.location.pathname}?${urlParams.toString()}`);
  };

  // Roles data
  const { data: roles = [], isLoading: rolesLoading, isError: rolesError } = useQuery<Role[]>({
    queryKey: ["/api/roles"],
  });

  // Users data — the unsearched directory, for name lookups elsewhere on the page.
  const { data: users = [] } = useQuery<User[]>({
    queryKey: ["/api/users"],
  });
  // The User Management tab's search goes to the server: /api/users takes
  // ?search (email, first name, last name, role) and defaults to its first
  // 1,000 rows, so a browser-side filter over that page could not find the
  // 1,001st user. The term is debounced; the previous rows stay while the
  // next search loads.
  const [debouncedUserSearch, setDebouncedUserSearch] = useState("");
  useEffect(() => {
    const t = setTimeout(() => setDebouncedUserSearch(searchTerm.trim()), 300);
    return () => clearTimeout(t);
  }, [searchTerm]);
  const { data: searchedUsers = [], isLoading: searchedUsersLoading, isError: searchedUsersError } = useQuery<User[]>({
    queryKey: ["/api/users", "search", debouncedUserSearch],
    queryFn: () => apiJson<User[]>(`/api/users${debouncedUserSearch ? `?search=${encodeURIComponent(debouncedUserSearch)}` : ""}`),
    placeholderData: (prev) => prev,
  });

  // Security logs for audit tab
  const { data: securityLogs = [], isLoading: logsLoading, isError: securityLogsError } = useQuery<any[]>({
    queryKey: ["/api/security-logs"],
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

  // Export the already-loaded security audit events as CSV — fully client-side.
  const exportAuditCsv = () => {
    const rows = (securityLogs as any[]) ?? [];
    if (!rows.length) { toast({ title: "No audit events to export", variant: "destructive" }); return; }
    const cols = Array.from(new Set(rows.flatMap((r) => Object.keys(r))))
      .filter((k) => rows.every((r) => typeof r[k] !== "object" || r[k] == null));
    // csvCell defangs formula prefixes: failed-login usernames and user agents
    // in these events are attacker-chosen.
    const csv = toCsv(cols, rows.map((r) => cols.map((c) => r[c])));
    const blob = new Blob([csv], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `security-audit-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(a); a.click(); a.remove();
    URL.revokeObjectURL(url);
    toast({ title: `Exported ${rows.length} audit events` });
  };

  // Role form
  const roleForm = useForm<CreateRoleForm>({
    resolver: zodResolver(createRoleSchema),
    defaultValues: {
      name: "",
      displayName: "",
      description: "",
      permissions: [],
      isSystemRole: false,
    },
  });

  // User form
  const userForm = useForm<CreateUserForm>({
    resolver: zodResolver(createUserSchema),
    defaultValues: {
      email: "",
      firstName: "",
      lastName: "",
      role: "analyst",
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

  // User mutations
  const createUserMutation = useMutation({
    mutationFn: async (data: CreateUserForm) => apiJson("/api/users", "POST", data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/users"] });
      toast({ title: "Success", description: "User created successfully" });
      setUserDialogOpen(false);
      userForm.reset();
    },
    onError: (error: any) => {
      if (isUnauthorizedError(error)) {
        toast({ title: "Unauthorized", description: "You are logged out", variant: "destructive" });
        setTimeout(() => { window.location.href = "/api/login"; }, 500);
        return;
      }
      toast({ title: "Error", description: "Failed to create user", variant: "destructive" });
    },
  });

  const updateUserMutation = useMutation({
    mutationFn: async ({ id, data }: { id: string; data: Partial<User> }) =>
      apiJson(`/api/users/${id}`, "PATCH", data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/users"] });
      // Same as the role dialog: close and reset, or the next submit creates a user.
      setEditingUser(null);
      setUserDialogOpen(false);
      userForm.reset();
      toast({ title: "Success", description: "User updated successfully" });
    },
    onError: (error: any) => {
      if (isUnauthorizedError(error)) {
        toast({ title: "Unauthorized", description: "You are logged out", variant: "destructive" });
        setTimeout(() => { window.location.href = "/api/login"; }, 500);
        return;
      }
      toast({ title: "Error", description: "Failed to update user", variant: "destructive" });
    },
  });

  const deleteUserMutation = useMutation({
    mutationFn: async (userId: string) => apiJson(`/api/users/${userId}`, "DELETE"),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/users"] });
      setDeletingUser(null);
      toast({ title: "Success", description: "User deleted successfully" });
    },
    onError: (error: any) => {
      if (isUnauthorizedError(error)) {
        toast({ title: "Unauthorized", description: "You are logged out", variant: "destructive" });
        setTimeout(() => { window.location.href = "/api/login"; }, 500);
        return;
      }
      toast({ title: "Error", description: "Failed to delete user", variant: "destructive" });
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

  const onSubmitUser = (data: CreateUserForm) => {
    if (editingUser) {
      updateUserMutation.mutate({ id: editingUser.id, data });
    } else {
      createUserMutation.mutate(data);
    }
  };

  const handleEditUser = (user: User) => {
    setEditingUser(user);
    userForm.reset({
      email: user.email || "",
      firstName: user.firstName || "",
      lastName: user.lastName || "",
      role: ((user as any).role as "admin" | "analyst") || "analyst",
    });
    setUserDialogOpen(true);
  };

  const getPermissionLabel = (permission: string) => {
    const perm = AVAILABLE_PERMISSIONS.find(p => p.id === permission);
    return perm ? perm.label : permission;
  };

  // The server did the searching; these are its rows.
  const filteredUsers = searchedUsers;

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
        title="Access Control" 
        icon={Shield}
        backTo="/"
      />

      <div className="container mx-auto py-6 px-4">
        <Tabs value={activeTab} onValueChange={handleTabChange} className="space-y-6">
          <TabsList className="grid w-full grid-cols-5 lg:w-auto lg:inline-flex">
            <TabsTrigger value="roles" className="flex items-center gap-2" data-testid="tab-roles">
              <Shield className="h-4 w-4" />
              <span className="hidden sm:inline">Roles</span>
            </TabsTrigger>
            <TabsTrigger value="users" className="flex items-center gap-2" data-testid="tab-users">
              <Users className="h-4 w-4" />
              <span className="hidden sm:inline">Users</span>
            </TabsTrigger>
            <TabsTrigger value="mfa" className="flex items-center gap-2" data-testid="tab-mfa">
              <Smartphone className="h-4 w-4" />
              <span className="hidden sm:inline">MFA</span>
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
          <TabsContent value="users" className="space-y-4">
            <div className="flex items-center justify-between flex-wrap gap-4">
              <div>
                <h2 className="text-2xl font-bold">User Management</h2>
                <p className="text-muted-foreground">Manage user accounts and access</p>
              </div>
              <div className="flex items-center gap-4">
                <div className="relative">
                  <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 h-4 w-4 text-muted-foreground" />
                  <Input
                    placeholder="Search users..."
                    value={searchTerm}
                    onChange={(e) => setSearchTerm(e.target.value)}
                    className="pl-9 w-64"
                    data-testid="input-search-users"
                  />
                </div>
                <Dialog open={userDialogOpen} onOpenChange={(open) => { setUserDialogOpen(open); if (!open) { setEditingUser(null); userForm.reset(); } }}>
                  <DialogTrigger asChild>
                    <Button data-testid="button-create-user">
                      <UserPlus className="h-4 w-4 mr-2" />
                      Add User
                    </Button>
                  </DialogTrigger>
                  <DialogContent>
                    <DialogHeader>
                      <DialogTitle>{editingUser ? "Edit User" : "Create New User"}</DialogTitle>
                      <DialogDescription>Configure user account details and permissions.</DialogDescription>
                    </DialogHeader>
                    <Form {...userForm}>
                      <form onSubmit={userForm.handleSubmit(onSubmitUser)} className="space-y-4">
                        <FormField
                          control={userForm.control}
                          name="email"
                          render={({ field }) => (
                            <FormItem>
                              <FormLabel>Email</FormLabel>
                              <FormControl>
                                <Input placeholder="user@example.com" {...field} data-testid="input-user-email" />
                              </FormControl>
                              <FormMessage />
                            </FormItem>
                          )}
                        />
                        <div className="grid grid-cols-2 gap-4">
                          <FormField
                            control={userForm.control}
                            name="firstName"
                            render={({ field }) => (
                              <FormItem>
                                <FormLabel>First Name</FormLabel>
                                <FormControl>
                                  <Input placeholder="John" {...field} data-testid="input-user-first-name" />
                                </FormControl>
                                <FormMessage />
                              </FormItem>
                            )}
                          />
                          <FormField
                            control={userForm.control}
                            name="lastName"
                            render={({ field }) => (
                              <FormItem>
                                <FormLabel>Last Name</FormLabel>
                                <FormControl>
                                  <Input placeholder="Doe" {...field} data-testid="input-user-last-name" />
                                </FormControl>
                                <FormMessage />
                              </FormItem>
                            )}
                          />
                        </div>
                        <FormField
                          control={userForm.control}
                          name="role"
                          render={({ field }) => (
                            <FormItem>
                              <FormLabel>Role</FormLabel>
                              <Select onValueChange={field.onChange} value={field.value}>
                                <FormControl>
                                  <SelectTrigger data-testid="select-user-role">
                                    <SelectValue placeholder="Select role" />
                                  </SelectTrigger>
                                </FormControl>
                                <SelectContent>
                                  <SelectItem value="admin">Administrator</SelectItem>
                                  <SelectItem value="content_developer">Content Developer</SelectItem>
                                  <SelectItem value="analyst">Security Analyst</SelectItem>
                                  <SelectItem value="viewer">Viewer (Read Only)</SelectItem>
                                </SelectContent>
                              </Select>
                              <FormMessage />
                            </FormItem>
                          )}
                        />
                        <div className="flex justify-end space-x-2">
                          <Button type="button" variant="outline" onClick={() => { setUserDialogOpen(false); setEditingUser(null); userForm.reset(); }}>
                            Cancel
                          </Button>
                          <Button type="submit" disabled={createUserMutation.isPending || updateUserMutation.isPending} data-testid="button-submit-user">
                            {editingUser ? "Update User" : "Create User"}
                          </Button>
                        </div>
                      </form>
                    </Form>
                  </DialogContent>
                </Dialog>
              </div>
            </div>

            {searchedUsersLoading ? (
              <Card className="animate-pulse">
                <CardContent className="h-64 bg-muted"></CardContent>
              </Card>
            ) : (
              <Card>
                <CardContent className="p-0">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>User</TableHead>
                        <TableHead>Email</TableHead>
                        <TableHead>Role</TableHead>
                        <TableHead>Status</TableHead>
                        <TableHead className="text-right">Actions</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {filteredUsers.map((user: User) => (
                        <TableRow key={user.id} data-testid={`row-user-${user.id}`}>
                          <TableCell className="font-medium">
                            <div className="flex items-center gap-2">
                              <div className="h-8 w-8 rounded-full bg-primary/10 flex items-center justify-center">
                                <Users className="h-4 w-4 text-primary" />
                              </div>
                              {user.firstName} {user.lastName}
                            </div>
                          </TableCell>
                          <TableCell>{user.email}</TableCell>
                          <TableCell>
                            <Badge variant={(user as any).role === 'admin' || (user as any).role === 'superadmin' ? 'default' : (user as any).role === 'content_developer' ? 'outline' : 'secondary'}>
                              {(user as any).role === 'superadmin' ? 'Super Admin' : (user as any).role === 'admin' ? 'Administrator' : (user as any).role === 'content_developer' ? 'Content Dev' : (user as any).role === 'viewer' ? 'Viewer' : 'Analyst'}
                            </Badge>
                          </TableCell>
                          <TableCell>
                            <Badge variant="outline" className="text-green-600">
                              <CheckCircle className="h-3 w-3 mr-1" />
                              Active
                            </Badge>
                          </TableCell>
                          <TableCell className="text-right">
                            <div className="flex justify-end gap-2">
                              <Button variant="ghost" size="sm" onClick={() => handleEditUser(user)} aria-label={`Edit user ${user.id}`} data-testid={`button-edit-user-${user.id}`}>
                                <Edit className="h-4 w-4" />
                              </Button>
                              {user.id !== (currentUser as any)?.id && (
                                <Button variant="ghost" size="sm" onClick={() => setDeletingUser(user)} aria-label={`Delete user ${user.id}`} data-testid={`button-delete-user-${user.id}`}>
                                  <Trash2 className="h-4 w-4 text-destructive" />
                                </Button>
                              )}
                            </div>
                          </TableCell>
                        </TableRow>
                      ))}
                      {filteredUsers.length === 0 && (
                        <TableRow>
                          <TableCell colSpan={5} className={`text-center py-8 ${searchedUsersError ? "text-red-500" : "text-muted-foreground"}`}>
                            {searchedUsersError ? "Couldn't load users — this is a load error, not an empty directory." : "No users found"}
                          </TableCell>
                        </TableRow>
                      )}
                    </TableBody>
                  </Table>
                </CardContent>
              </Card>
            )}

            <AlertDialog open={!!deletingUser} onOpenChange={() => setDeletingUser(null)}>
              <AlertDialogContent>
                <AlertDialogHeader>
                  <AlertDialogTitle>Delete User</AlertDialogTitle>
                  <AlertDialogDescription>
                    Are you sure you want to delete {deletingUser?.firstName} {deletingUser?.lastName}? This action cannot be undone.
                  </AlertDialogDescription>
                </AlertDialogHeader>
                <AlertDialogFooter>
                  <AlertDialogCancel>Cancel</AlertDialogCancel>
                  <AlertDialogAction
                    onClick={() => deletingUser && deleteUserMutation.mutate(deletingUser.id)}
                    className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
                    data-testid="button-confirm-delete-user"
                  >
                    Delete
                  </AlertDialogAction>
                </AlertDialogFooter>
              </AlertDialogContent>
            </AlertDialog>
          </TabsContent>

          {/* MFA Tab */}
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
                        <TableCell>{session.createdAt && !isNaN(new Date(session.createdAt).getTime()) ? new Date(session.createdAt).toLocaleString() : "N/A"}</TableCell>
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
          <TabsContent value="audit" className="space-y-4">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="text-2xl font-bold">Security Audit Log</h2>
                <p className="text-muted-foreground">Review security-related events and user activities</p>
              </div>
              <Button variant="outline" onClick={exportAuditCsv} data-testid="button-export-audit">
                <FileText className="h-4 w-4 mr-2" />
                Export Log
              </Button>
            </div>

            <Card>
              <CardContent className="p-0">
                {logsLoading ? (
                  <div className="p-8 text-center text-muted-foreground">Loading audit logs...</div>
                ) : (
                  <ScrollArea className="h-[500px]">
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>Timestamp</TableHead>
                          <TableHead>Event</TableHead>
                          <TableHead>User</TableHead>
                          <TableHead>Details</TableHead>
                          <TableHead>Severity</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {securityLogs.length > 0 ? (
                          securityLogs.slice(0, 50).map((log: any, index) => (
                            <TableRow key={log.id || index} data-testid={`row-audit-${log.id || index}`}>
                              <TableCell className="font-mono text-xs">
                                {new Date(log.timestamp || Date.now()).toLocaleString()}
                              </TableCell>
                              <TableCell>
                                <Badge variant="outline">{log.action || log.category || 'Event'}</Badge>
                              </TableCell>
                              <TableCell>{log.user || log.userId || 'System'}</TableCell>
                              <TableCell className="max-w-xs truncate">{log.message || log.details || '-'}</TableCell>
                              <TableCell>
                                <Badge variant={log.level === 'error' ? 'destructive' : log.level === 'warn' ? 'secondary' : 'outline'}>
                                  {log.level || 'info'}
                                </Badge>
                              </TableCell>
                            </TableRow>
                          ))
                        ) : (
                          <TableRow>
                            <TableCell colSpan={5} className="text-center py-8 text-muted-foreground">
                              <History className="h-10 w-10 mx-auto mb-2 opacity-50" />
                              <p className={securityLogsError ? "text-red-500" : undefined}>
                                {securityLogsError ? "Couldn't load audit logs — this is a load error, not an empty trail." : "No audit logs available"}
                              </p>
                              <p className="text-xs mt-1">Security events will appear here as they occur</p>
                            </TableCell>
                          </TableRow>
                        )}
                      </TableBody>
                    </Table>
                  </ScrollArea>
                )}
              </CardContent>
            </Card>
          </TabsContent>
        </Tabs>
      </div>
    </div>
    </RoleGuard>
  );
}
