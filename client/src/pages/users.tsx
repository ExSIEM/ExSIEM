import { useState, useEffect, useMemo } from "react";
import { useAuth } from "@/hooks/useAuth";
import { RoleGuard } from "@/components/RoleGuard";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { Form, FormControl, FormField, FormItem, FormLabel, FormMessage } from "@/components/ui/form";
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle } from "@/components/ui/alert-dialog";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useQuery, useInfiniteQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { useForm } from "react-hook-form";
import type { User } from "@shared/schema";
import { partialForPatch } from "@shared/zodPatch";
import { lazyZodResolver } from "@/lib/lazyZodResolver";

import { apiJson, apiRequest } from "@/lib/queryClient";
import { useToast } from "@/hooks/use-toast";
import { Link, useLocation } from "wouter";
import {
  ArrowLeft,
  Plus,
  Users as UsersIcon,
  Edit,
  Trash2,
  Shield,
  User as UserIcon,
  Mail,
  Calendar,
  Search,
  KeyRound,
  Eye,
  EyeOff,
  Bot,
  Building2,
  Loader2
} from "lucide-react";
import { Checkbox } from "@/components/ui/checkbox";
import { isUnauthorizedError } from "@/lib/authUtils";
import { z } from "zod";
import { EmbeddableBody, EmbeddableHeader } from "@/components/layout/Embeddable";
import { formatDate } from "@/lib/clock";

type UserWithRole = User & { role: string };

// Both are loaded when a form first validates (lib/lazyZodResolver).
const loadCreateUserSchema = () => import("@shared/schema").then(({ insertUserSchema }) => insertUserSchema.extend({
  email: z.string().email("Valid email is required"),
  firstName: z.string().min(1, "First name is required"),
  lastName: z.string().min(1, "Last name is required"),
  role: z.enum(["admin", "content_developer", "analyst", "viewer"]),
  password: z.string().min(8, "Password must be at least 8 characters").optional(),
}));

const loadUpdateUserSchema = () => loadCreateUserSchema().then((createUserSchema) => partialForPatch(createUserSchema).extend({
  role: z.enum(["admin", "content_developer", "analyst", "viewer"]).optional()
}));

type CreateUserForm = z.infer<Awaited<ReturnType<typeof loadCreateUserSchema>>>;
type UpdateUserForm = z.infer<Awaited<ReturnType<typeof loadUpdateUserSchema>>>;

// ─── MSSP tenant-access dialog (superadmin only) ──────────────────────────────
// Grants a non-superadmin account the right to switch its tenant VIEW to the
// checked tenants (the isolation middleware enforces the grant server-side on
// every request). The user's own home tenant is implicit and not listed.
function TenantGrantsDialog({ user, onClose }: { user: any | null; onClose: () => void }) {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [checked, setChecked] = useState<Set<string>>(new Set());

  const { data: tenants = [] } = useQuery<any[]>({
    queryKey: ["/api/tenants"],
    enabled: !!user,
  });
  const { data: current = [], isLoading } = useQuery<Array<{ tenantId: string }>>({
    queryKey: [`/api/users/${user?.id}/tenant-grants`],
    enabled: !!user,
  });

  useEffect(() => {
    if (user) setChecked(new Set(current.map((g) => g.tenantId)));
  }, [user?.id, current.length]);

  const save = useMutation({
    mutationFn: () => apiJson(`/api/users/${user.id}/tenant-grants`, "PUT", { tenantIds: Array.from(checked) }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: [`/api/users/${user?.id}/tenant-grants`] });
      toast({ title: "Tenant access updated", description: `${user.email ?? user.id} may now view ${checked.size} additional tenant(s)` });
      onClose();
    },
    onError: (err: any) => {
      toast({ title: "Failed to update tenant access", description: err?.message || "Operation failed", variant: "destructive" });
    },
  });

  const selectable = (Array.isArray(tenants) ? tenants : []).filter((t: any) => t.id !== user?.tenantId);

  return (
    <Dialog open={!!user} onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="max-w-md">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Building2 className="h-5 w-5" />
            Tenant Access — {user?.email ?? user?.id}
          </DialogTitle>
          <DialogDescription>
            Grants view/triage access: in a granted tenant this user acts at
            analyst level (read and triage) and cannot manage that tenant's
            users or configuration, whatever their home role. Checked tenants
            appear in their switcher and are enforced server-side on every
            request; their home tenant is always included.
          </DialogDescription>
        </DialogHeader>
        {isLoading ? (
          <div className="flex justify-center py-6"><Loader2 className="h-6 w-6 animate-spin text-muted-foreground" /></div>
        ) : selectable.length === 0 ? (
          <p className="text-sm text-muted-foreground py-4">No other tenants exist yet.</p>
        ) : (
          <div className="space-y-1 max-h-72 overflow-y-auto py-2">
            {selectable.map((t: any) => (
              <label key={t.id} className="flex items-center gap-2 text-sm cursor-pointer">
                <Checkbox
                  checked={checked.has(t.id)}
                  onCheckedChange={(on) => {
                    setChecked((prev) => {
                      const next = new Set(prev);
                      if (on) next.add(t.id); else next.delete(t.id);
                      return next;
                    });
                  }}
                  aria-label={`Grant access to tenant ${t.name}`}
                />
                <span className="truncate">{t.name}</span>
              </label>
            ))}
          </div>
        )}
        <div className="flex justify-end gap-2">
          <Button variant="outline" onClick={onClose} disabled={save.isPending}>Cancel</Button>
          <Button onClick={() => save.mutate()} disabled={save.isPending || isLoading} data-testid="button-save-tenant-grants">
            {save.isPending && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
            Save Access
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  );
}

/**
 * `embedded` — rendered as the Users tab of User Management (client/src/pages/roles.tsx):
 * no page header of its own, the Add User button sits above the list.
 */
export default function Users({ embedded = false }: { embedded?: boolean } = {}) {
  const { user: currentUser } = useAuth();
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [, setLocation] = useLocation();
  const [isCreateDialogOpen, setIsCreateDialogOpen] = useState(false);
  const [editingUser, setEditingUser] = useState<User | null>(null);
  const [deletingUser, setDeletingUser] = useState<User | null>(null);
  const [searchTerm, setSearchTerm] = useState("");
  const [resetPasswordUser, setResetPasswordUser] = useState<User | null>(null);
  const [newPassword, setNewPassword] = useState("");
  const [showNewPassword, setShowNewPassword] = useState(false);
  const [tenantGrantsUser, setTenantGrantsUser] = useState<any | null>(null);

  // Role guard is handled by <RoleGuard minimum="admin"> below

  // The search runs on the server over the whole directory. The page used to
  // fetch the first 1000 rows and filter them in the browser, so a directory
  // above 1000 users could not find the 1001st by search, and the row count
  // was the loaded subset. The term is debounced so a keystroke is not a
  // request; the list pages by offset and reads X-Total-Count.
  const [searchQuery, setSearchQuery] = useState("");
  useEffect(() => {
    const t = setTimeout(() => setSearchQuery(searchTerm.trim()), 300);
    return () => clearTimeout(t);
  }, [searchTerm]);
  const USERS_FETCH = 1000;
  const {
    data: userPages, isLoading, error: usersError, fetchNextPage, hasNextPage, isFetchingNextPage,
  } = useInfiniteQuery<{ items: any[]; total: number }>({
    // Prefix-matches the /api/users invalidations the mutations fire.
    queryKey: ["/api/users", searchQuery],
    queryFn: async ({ pageParam }) => {
      const params = new URLSearchParams({ limit: String(USERS_FETCH), offset: String(pageParam) });
      if (searchQuery) params.set("search", searchQuery);
      const r = await apiRequest(`/api/users?${params}`, "GET");
      if (!r.ok) throw new Error(`Failed to fetch users: ${r.status}`);
      const items = await r.json();
      const total = parseInt(r.headers.get("X-Total-Count") || "0", 10);
      return { items: Array.isArray(items) ? items : [], total: Number.isFinite(total) ? total : 0 };
    },
    initialPageParam: 0,
    getNextPageParam: (last, pages) => {
      const loaded = pages.reduce((n, p) => n + p.items.length, 0);
      return last.items.length === USERS_FETCH && loaded < last.total ? loaded : undefined;
    },
  });
  const users = useMemo(() => userPages?.pages.flatMap((p) => p.items) ?? [], [userPages]);
  const usersTotal = userPages?.pages[0]?.total ?? users.length;

  // The directory list defaults to 1000 rows, so these tiles must be counted
  // server-side — folded over `users` they stopped growing at the cap and the
  // admin/non-admin split described only the loaded page.
  const { data: userStats } = useQuery<{ total: number; admins: number; nonAdmins: number; active: number }>({
    queryKey: ["/api/users/stats"],
  });

  // AI access audit matrix → mark which users have a model/task restriction.
  const { data: accessMatrix } = useQuery<any>({ queryKey: ["/api/ai/access-matrix"] });
  const accessByUser = new Map<string, any>((accessMatrix?.matrix ?? []).map((m: any) => [m.userId, m]));

  // A session-expiry (401) redirect is handled in an effect below. The render
  // path must NOT return early here: hooks are declared *after* this point, so
  // an early return would change the hook count between renders (the /api/users
  // query 403s for non-admins) and crash with React error #310. Error/role
  // handling now happens after all hooks, inside <RoleGuard>.
  useEffect(() => {
    if (usersError && isUnauthorizedError(usersError as Error)) {
      const t = setTimeout(() => { window.location.href = "/api/login"; }, 500);
      return () => clearTimeout(t);
    }
  }, [usersError]);

  const [showCreatePassword, setShowCreatePassword] = useState(false);

  const createForm = useForm<CreateUserForm>({
    resolver: lazyZodResolver(loadCreateUserSchema),
    defaultValues: {
      email: "",
      firstName: "",
      lastName: "",
      role: "analyst",
      password: "",
    }
  });

  const editForm = useForm<UpdateUserForm>({
    resolver: lazyZodResolver(loadUpdateUserSchema),
  });

  const createUserMutation = useMutation({
    mutationFn: async (data: CreateUserForm) => {
      return apiJson<User>("/api/users", "POST", data);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/users"] });
      // A distinct query key (["/api/users/stats"]) feeds the Total/Admins/
      // Non-Admins/Active tiles — the /users invalidation above does not
      // cover it (TanStack Query matches by key-array equality, not URL
      // prefix), so a newly created admin never bumps the Admins tile.
      void queryClient.invalidateQueries({ queryKey: ["/api/users/stats"] });
      setIsCreateDialogOpen(false);
      createForm.reset();
      toast({
        title: "Success",
        description: "User created successfully",
      });
    },
    onError: (error: any) => {
      if (isUnauthorizedError(error)) {
        toast({
          title: "Unauthorized",
          description: "You are logged out. Logging in again...",
          variant: "destructive",
        });
        setTimeout(() => {
          window.location.href = "/api/login";
        }, 500);
        return;
      }
      toast({
        title: "Error",
        description: error?.message || "Failed to create user",
        variant: "destructive",
      });
    },
  });

  const updateUserMutation = useMutation({
    mutationFn: async ({ id, data }: { id: string; data: UpdateUserForm }) => {
      return apiJson<User>(`/api/users/${id}`, "PATCH", data);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/users"] });
      void queryClient.invalidateQueries({ queryKey: ["/api/users/stats"] });
      setEditingUser(null);
      editForm.reset();
      toast({
        title: "Success",
        description: "User updated successfully",
      });
    },
    onError: (error: any) => {
      if (isUnauthorizedError(error)) {
        toast({
          title: "Unauthorized",
          description: "You are logged out. Logging in again...",
          variant: "destructive",
        });
        setTimeout(() => {
          window.location.href = "/api/login";
        }, 500);
        return;
      }
      toast({
        title: "Error",
        description: error?.message || "Failed to update user",
        variant: "destructive",
      });
    },
  });

  const deleteUserMutation = useMutation({
    mutationFn: async (userId: string) => {
      return apiJson(`/api/users/${userId}`, "DELETE");
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/users"] });
      void queryClient.invalidateQueries({ queryKey: ["/api/users/stats"] });
      setDeletingUser(null);
      toast({
        title: "Success",
        description: "User deleted successfully",
      });
    },
    onError: (error: any) => {
      if (isUnauthorizedError(error)) {
        toast({
          title: "Unauthorized",
          description: "You are logged out. Logging in again...",
          variant: "destructive",
        });
        setTimeout(() => {
          window.location.href = "/api/login";
        }, 500);
        return;
      }
      toast({
        title: "Error",
        description: error?.message || "Failed to delete user",
        variant: "destructive",
      });
    },
  });

  const resetPasswordMutation = useMutation({
    mutationFn: async ({ userId, password }: { userId: string; password: string }) => {
      return apiJson(`/api/users/${userId}/reset-password`, "POST", { newPassword: password });
    },
    onSuccess: () => {
      setResetPasswordUser(null);
      setNewPassword("");
      toast({ title: "Success", description: "Password reset successfully" });
    },
    onError: (err: any) => {
      toast({ title: "Error", description: err?.message || "Failed to reset password", variant: "destructive" });
    },
  });

  // Per-user AI model access (granular allowlist)
  const [modelAccessUser, setModelAccessUser] = useState<any | null>(null);
  const [selectedModelIds, setSelectedModelIds] = useState<string[]>([]);
  const { data: modelAccess } = useQuery<any>({
    queryKey: ["/api/users", modelAccessUser?.id, "model-access"],
    queryFn: () => apiJson(`/api/users/${modelAccessUser.id}/model-access`, "GET"),
    enabled: !!modelAccessUser,
  });
  useEffect(() => {
    if (modelAccess) setSelectedModelIds(modelAccess.allowedModelIds ?? []);
  }, [modelAccess]);
  const [selectedTaskTypes, setSelectedTaskTypes] = useState<string[]>([]);
  const { data: taskAccess } = useQuery<any>({
    queryKey: ["/api/users", modelAccessUser?.id, "task-access"],
    queryFn: () => apiJson(`/api/users/${modelAccessUser.id}/task-access`, "GET"),
    enabled: !!modelAccessUser,
  });
  useEffect(() => {
    if (taskAccess) setSelectedTaskTypes(taskAccess.allowedTaskTypes ?? []);
  }, [taskAccess]);

  const saveAccessMutation = useMutation({
    mutationFn: async ({ userId, modelIds, taskTypes }: { userId: string; modelIds: string[]; taskTypes: string[] }) => {
      await apiJson(`/api/users/${userId}/model-access`, "PUT", { modelIds });
      await apiJson(`/api/users/${userId}/task-access`, "PUT", { taskTypes });
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/users", modelAccessUser?.id, "model-access"] });
      queryClient.invalidateQueries({ queryKey: ["/api/users", modelAccessUser?.id, "task-access"] });
      queryClient.invalidateQueries({ queryKey: ["/api/ai/access-matrix"] });
      setModelAccessUser(null);
      toast({ title: "Saved", description: "AI access updated for this user." });
    },
    onError: (err: any) => toast({ title: "Error", description: err?.message || "Failed to update AI access", variant: "destructive" }),
  });

  const onCreateUser = (data: CreateUserForm) => {
    createUserMutation.mutate(data);
  };

  const onUpdateUser = (data: UpdateUserForm) => {
    if (editingUser) {
      updateUserMutation.mutate({ id: editingUser.id, data });
    }
  };

  const startEdit = (user: UserWithRole) => {
    setEditingUser(user);
    editForm.reset({
      email: user.email || "",
      firstName: user.firstName || "",
      lastName: user.lastName || "",
      role: (user.role || "analyst") as "admin" | "content_developer" | "analyst" | "viewer"
    });
  };

  // Now that every hook has run, it's safe to short-circuit on a genuine load
  // error. Wrapped in RoleGuard so a non-admin (whose /api/users request is
  // forbidden) sees the standard access-denied page, not a scary error card.
  if (usersError && !isUnauthorizedError(usersError as Error)) {
    return (
      <RoleGuard minimum="admin" fallback="page">
        <div className="flex min-h-[60vh] items-center justify-center">
          <Card className="max-w-md w-full">
            <CardHeader>
              <CardTitle className="text-red-600">Failed to Load Users</CardTitle>
              <CardDescription>
                {(usersError as Error)?.message || "An unexpected error occurred while fetching users."}
              </CardDescription>
            </CardHeader>
            <CardContent>
              <Button onClick={() => window.location.reload()} className="w-full">
                Retry
              </Button>
            </CardContent>
          </Card>
        </div>
      </RoleGuard>
    );
  }

  // The server did the searching (email, first/last name, role); these are its rows.
  const filteredUsers = users as UserWithRole[];

  if (isLoading) {
    return (
      <div className="flex min-h-[60vh] items-center justify-center">
        <div className="text-center">
          <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-blue-600 mx-auto mb-4"></div>
          <p className="text-foreground/80">Loading users...</p>
        </div>
      </div>
    );
  }

  return (
    <RoleGuard minimum="admin" fallback="page">
    <div>
      <EmbeddableHeader embedded={embedded} title="User Management" icon={UsersIcon} backTo="/">
        <Dialog open={isCreateDialogOpen} onOpenChange={setIsCreateDialogOpen}>
            <DialogTrigger asChild>
              <Button className="flex items-center space-x-2" data-testid="button-add-user">
                <Plus className="h-4 w-4" />
                <span>Add User</span>
              </Button>
            </DialogTrigger>
            <DialogContent>
              <DialogHeader>
                <DialogTitle>Create New User</DialogTitle>
                <DialogDescription>
                  Add a new analyst to your security team
                </DialogDescription>
              </DialogHeader>
              <Form {...createForm}>
                <form onSubmit={createForm.handleSubmit(onCreateUser)} className="space-y-4">
                  <FormField
                    control={createForm.control}
                    name="email"
                    render={({ field }) => (
                      <FormItem>
                        <FormLabel>Email</FormLabel>
                        <FormControl>
                          <Input type="email" placeholder="analyst@company.com" {...field} />
                        </FormControl>
                        <FormMessage />
                      </FormItem>
                    )}
                  />
                  <div className="grid grid-cols-2 gap-4">
                    <FormField
                      control={createForm.control}
                      name="firstName"
                      render={({ field }) => (
                        <FormItem>
                          <FormLabel>First Name</FormLabel>
                          <FormControl>
                            <Input placeholder="John" {...field} />
                          </FormControl>
                          <FormMessage />
                        </FormItem>
                      )}
                    />
                    <FormField
                      control={createForm.control}
                      name="lastName"
                      render={({ field }) => (
                        <FormItem>
                          <FormLabel>Last Name</FormLabel>
                          <FormControl>
                            <Input placeholder="Doe" {...field} />
                          </FormControl>
                          <FormMessage />
                        </FormItem>
                      )}
                    />
                  </div>
                  <FormField
                    control={createForm.control}
                    name="role"
                    render={({ field }) => (
                      <FormItem>
                        <FormLabel>Role</FormLabel>
                        <Select onValueChange={field.onChange} defaultValue={field.value}>
                          <FormControl>
                            <SelectTrigger>
                              <SelectValue placeholder="Select a role" />
                            </SelectTrigger>
                          </FormControl>
                          <SelectContent>
                            <SelectItem value="viewer">Viewer (Read Only)</SelectItem>
                            <SelectItem value="analyst">Analyst</SelectItem>
                            <SelectItem value="content_developer">Content Developer</SelectItem>
                            <SelectItem value="admin">Administrator</SelectItem>
                          </SelectContent>
                        </Select>
                        <FormMessage />
                      </FormItem>
                    )}
                  />
                  <FormField
                    control={createForm.control}
                    name="password"
                    render={({ field }) => (
                      <FormItem>
                        <FormLabel>Initial Password <span className="text-xs text-muted-foreground">(optional)</span></FormLabel>
                        <FormControl>
                          <div className="relative">
                            <Input
                              type={showCreatePassword ? "text" : "password"}
                              placeholder="Leave blank to set later"
                              {...field}
                            />
                            <button
                              type="button"
                              className="absolute right-3 top-2.5 text-muted-foreground hover:text-foreground"
                              onClick={() => setShowCreatePassword(!showCreatePassword)}
                            >
                              {showCreatePassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                            </button>
                          </div>
                        </FormControl>
                        <FormMessage />
                      </FormItem>
                    )}
                  />
                  <div className="flex justify-end space-x-2">
                    <Button
                      type="button"
                      variant="outline"
                      onClick={() => setIsCreateDialogOpen(false)}
                    >
                      Cancel
                    </Button>
                    <Button type="submit" disabled={createUserMutation.isPending}>
                      {createUserMutation.isPending ? "Creating..." : "Create User"}
                    </Button>
                  </div>
                </form>
              </Form>
            </DialogContent>
          </Dialog>
      </EmbeddableHeader>

      {/* Main Content */}
      <EmbeddableBody embedded={embedded}>
        {/* Stats Cards */}
        <div className="grid md:grid-cols-3 gap-6 mb-8">
          <Card>
            <CardContent className="p-4">
              <div className="flex items-center space-x-2">
                <UsersIcon className="h-5 w-5 text-blue-600" />
                <div>
                  <p className="text-sm font-medium text-foreground/80">Total Users</p>
                  <p className="text-2xl font-bold text-foreground">{userStats?.total ?? "—"}</p>
                </div>
              </div>
            </CardContent>
          </Card>
          
          <Card>
            <CardContent className="p-4">
              <div className="flex items-center space-x-2">
                <Shield className="h-5 w-5 text-green-600" />
                <div>
                  <p className="text-sm font-medium text-foreground/80">Administrators</p>
                  <p className="text-2xl font-bold text-foreground">
                    {userStats?.admins ?? "—"}
                  </p>
                </div>
              </div>
            </CardContent>
          </Card>
          
          <Card>
            <CardContent className="p-4">
              <div className="flex items-center space-x-2">
                <UserIcon className="h-5 w-5 text-purple-600" />
                <div>
                  <p className="text-sm font-medium text-foreground/80">Non-Admin Users</p>
                  <p className="text-2xl font-bold text-foreground">
                    {userStats?.nonAdmins ?? "—"}
                  </p>
                </div>
              </div>
            </CardContent>
          </Card>
        </div>

        {/* Search and Filter */}
        <Card className="mb-6">
          <CardContent className="p-4">
            <div className="flex items-center space-x-2">
              <Search className="h-4 w-4 text-muted-foreground" />
              <Input
                placeholder="Search users by name, email, or role..."
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                className="flex-1"
              />
            </div>
          </CardContent>
        </Card>

        {/* Users Table */}
        <Card>
          <CardHeader>
            <CardTitle>Users{usersTotal > filteredUsers.length ? ` (${filteredUsers.length} of ${usersTotal})` : filteredUsers.length ? ` (${filteredUsers.length})` : ""}</CardTitle>
            <CardDescription>
              Manage analyst accounts and permissions
            </CardDescription>
          </CardHeader>
          <CardContent>
            <div className="overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>User</TableHead>
                    <TableHead>Email</TableHead>
                    <TableHead>Role</TableHead>
                    <TableHead>Created</TableHead>
                    <TableHead className="text-right">Actions</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {filteredUsers.map((user) => (
                    <TableRow key={user.id}>
                      <TableCell>
                        <div className="flex items-center space-x-3">
                          {user.profileImageUrl ? (
                            <img 
                              src={user.profileImageUrl} 
                              alt="Profile"
                              className="h-8 w-8 rounded-full object-cover"
                            />
                          ) : (
                            <div className="h-8 w-8 rounded-full bg-muted flex items-center justify-center">
                              <UserIcon className="h-4 w-4 text-foreground/80" />
                            </div>
                          )}
                          <div>
                            <p className="font-medium text-foreground">
                              {user.firstName && user.lastName 
                                ? `${user.firstName} ${user.lastName}`
                                : user.email || 'Unknown User'
                              }
                            </p>
                            {user.id === (currentUser as any)?.id && (
                              <Badge variant="secondary" className="text-xs">You</Badge>
                            )}
                          </div>
                        </div>
                      </TableCell>
                      <TableCell>
                        <div className="flex items-center space-x-1">
                          <Mail className="h-3 w-3 text-muted-foreground" />
                          <span className="text-sm text-foreground/80">
                            {user.email || 'No email'}
                          </span>
                        </div>
                      </TableCell>
                      <TableCell>
                        <Badge variant={user.role === 'admin' || user.role === 'superadmin' ? 'default' : user.role === 'content_developer' ? 'outline' : 'secondary'}>
                          {user.role === 'superadmin' ? 'Super Admin' : user.role === 'admin' ? 'Administrator' : user.role === 'content_developer' ? 'Content Dev' : user.role === 'viewer' ? 'Viewer' : 'Analyst'}
                        </Badge>
                      </TableCell>
                      <TableCell>
                        <div className="flex items-center space-x-1">
                          <Calendar className="h-3 w-3 text-muted-foreground" />
                          <span className="text-sm text-foreground/80">
                            {formatDate(user.createdAt, 'Unknown')}
                          </span>
                        </div>
                      </TableCell>
                      <TableCell className="text-right">
                        <div className="flex justify-end space-x-2">
                          <Button
                            variant="outline"
                            size="sm"
                            onClick={() => startEdit(user)}
                            title="Edit user"
                            aria-label={`Edit user ${user.email ?? ""}`}
                          >
                            <Edit className="h-3 w-3" />
                          </Button>
                          <Button
                            variant="outline"
                            size="sm"
                            onClick={() => { setResetPasswordUser(user); setNewPassword(""); setShowNewPassword(false); }}
                            title="Reset password"
                            aria-label={`Reset password for ${user.email ?? ""}`}
                          >
                            <KeyRound className="h-3 w-3" />
                          </Button>
                          <Button
                            variant="outline"
                            size="sm"
                            onClick={() => setModelAccessUser(user)}
                            title={(() => { const a = accessByUser.get(user.id); const r = a && (a.models?.restricted || a.tasks?.restricted); return r ? "AI access: restricted" : "AI access: full (click to limit)"; })()}
                            data-testid="model-access-btn"
                            aria-label={`AI model and task access for ${user.email ?? ""}`}
                            className={(accessByUser.get(user.id)?.models?.restricted || accessByUser.get(user.id)?.tasks?.restricted) ? "border-amber-400 text-amber-600" : ""}
                          >
                            <Bot className="h-3 w-3" />
                          </Button>
                          {(currentUser as any)?.role === 'superadmin' && user.role !== 'superadmin' && (
                            <Button
                              variant="outline"
                              size="sm"
                              onClick={() => setTenantGrantsUser(user)}
                              title="Tenant access (MSSP grants)"
                              aria-label={`Tenant access for ${user.email ?? ""}`}
                              data-testid={`tenant-grants-btn-${user.id}`}
                            >
                              <Building2 className="h-3 w-3" />
                            </Button>
                          )}
                          <Button
                            variant="outline"
                            size="sm"
                            onClick={() => setDeletingUser(user)}
                            disabled={user.id === (currentUser as any)?.id}
                            title="Delete user"
                            aria-label={`Delete user ${user.email ?? ""}`}
                          >
                            <Trash2 className="h-3 w-3" />
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
              {hasNextPage && (
                <div className="flex justify-center pt-3">
                  <Button variant="outline" size="sm" onClick={() => void fetchNextPage()} disabled={isFetchingNextPage} data-testid="button-load-more-users">
                    {isFetchingNextPage ? "Loading…" : `Load ${Math.min(USERS_FETCH, usersTotal - users.length)} more (${usersTotal - users.length} on the server)`}
                  </Button>
                </div>
              )}
            </div>
          </CardContent>
        </Card>
      </EmbeddableBody>

      <TenantGrantsDialog user={tenantGrantsUser} onClose={() => setTenantGrantsUser(null)} />

      {/* Edit User Dialog */}
      <Dialog open={!!editingUser} onOpenChange={() => setEditingUser(null)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Edit User</DialogTitle>
            <DialogDescription>
              Update user information and permissions
            </DialogDescription>
          </DialogHeader>
          <Form {...editForm}>
            <form onSubmit={editForm.handleSubmit(onUpdateUser)} className="space-y-4">
              <FormField
                control={editForm.control}
                name="email"
                render={({ field }) => (
                  <FormItem>
                    <FormLabel>Email</FormLabel>
                    <FormControl>
                      <Input type="email" {...field} />
                    </FormControl>
                    <FormMessage />
                  </FormItem>
                )}
              />
              <div className="grid grid-cols-2 gap-4">
                <FormField
                  control={editForm.control}
                  name="firstName"
                  render={({ field }) => (
                    <FormItem>
                      <FormLabel>First Name</FormLabel>
                      <FormControl>
                        <Input {...field} />
                      </FormControl>
                      <FormMessage />
                    </FormItem>
                  )}
                />
                <FormField
                  control={editForm.control}
                  name="lastName"
                  render={({ field }) => (
                    <FormItem>
                      <FormLabel>Last Name</FormLabel>
                      <FormControl>
                        <Input {...field} />
                      </FormControl>
                      <FormMessage />
                    </FormItem>
                  )}
                />
              </div>
              <FormField
                control={editForm.control}
                name="role"
                render={({ field }) => (
                  <FormItem>
                    <FormLabel>Role</FormLabel>
                    <Select onValueChange={field.onChange} value={field.value}>
                      <FormControl>
                        <SelectTrigger>
                          <SelectValue />
                        </SelectTrigger>
                      </FormControl>
                      <SelectContent>
                        <SelectItem value="viewer">Viewer (Read Only)</SelectItem>
                        <SelectItem value="analyst">Analyst</SelectItem>
                        <SelectItem value="content_developer">Content Developer</SelectItem>
                        <SelectItem value="admin">Administrator</SelectItem>
                      </SelectContent>
                    </Select>
                    <FormMessage />
                  </FormItem>
                )}
              />
              <div className="flex justify-end space-x-2">
                <Button
                  type="button"
                  variant="outline"
                  onClick={() => setEditingUser(null)}
                >
                  Cancel
                </Button>
                <Button type="submit" disabled={updateUserMutation.isPending}>
                  {updateUserMutation.isPending ? "Updating..." : "Update User"}
                </Button>
              </div>
            </form>
          </Form>
        </DialogContent>
      </Dialog>

      {/* Delete Confirmation Dialog */}
      <AlertDialog open={!!deletingUser} onOpenChange={() => setDeletingUser(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete User</AlertDialogTitle>
            <AlertDialogDescription>
              Are you sure you want to delete "{deletingUser?.firstName} {deletingUser?.lastName}" ({deletingUser?.email})?
              This action cannot be undone.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => deletingUser && deleteUserMutation.mutate(deletingUser.id)}
              className="bg-red-600 hover:bg-red-700"
            >
              {deleteUserMutation.isPending ? "Deleting..." : "Delete"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Reset Password Dialog */}
      <Dialog open={!!resetPasswordUser} onOpenChange={(open) => { if (!open) { setResetPasswordUser(null); setNewPassword(""); } }}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <KeyRound className="h-5 w-5 text-amber-500" />
              Reset Password
            </DialogTitle>
            <DialogDescription>
              Set a new password for {resetPasswordUser?.firstName} {resetPasswordUser?.lastName} ({resetPasswordUser?.email}).
              They will need to use this new password on their next login.
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-4 py-2">
            <div className="space-y-2">
              <Label htmlFor="new-password">New Password</Label>
              <div className="relative">
                <Input
                  id="new-password"
                  type={showNewPassword ? "text" : "password"}
                  placeholder="Min. 8 characters"
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  className="pr-10"
                />
                <button
                  type="button"
                  className="absolute right-3 top-2.5 text-muted-foreground hover:text-muted-foreground"
                  onClick={() => setShowNewPassword(!showNewPassword)}
                >
                  {showNewPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
              {newPassword && newPassword.length < 8 && (
                <p className="text-xs text-red-500">Password must be at least 8 characters</p>
              )}
            </div>
          </div>
          <div className="flex justify-end space-x-2">
            <Button variant="outline" onClick={() => { setResetPasswordUser(null); setNewPassword(""); }}>
              Cancel
            </Button>
            <Button
              onClick={() => resetPasswordUser && resetPasswordMutation.mutate({ userId: resetPasswordUser.id, password: newPassword })}
              disabled={newPassword.length < 8 || resetPasswordMutation.isPending}
              className="bg-amber-600 hover:bg-amber-700 text-zinc-50"
            >
              {resetPasswordMutation.isPending ? "Resetting..." : "Reset Password"}
            </Button>
          </div>
        </DialogContent>
      </Dialog>

      {/* Per-user AI access (granular: which models + which tasks) */}
      <Dialog open={!!modelAccessUser} onOpenChange={(open) => { if (!open) setModelAccessUser(null); }}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2"><Bot className="h-5 w-5" /> AI Access</DialogTitle>
            <DialogDescription>
              Control exactly what AI {modelAccessUser?.firstName || modelAccessUser?.email} may use. For each section,
              select none = unrestricted (default), or select specific items to restrict the user to exactly those.
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-4 max-h-[28rem] overflow-auto">
            <div>
              <p className="text-sm font-medium mb-2">Models</p>
              <div className="space-y-2" data-testid="model-access-list">
                {(modelAccess?.availableModels ?? []).length === 0 && (
                  <p className="text-sm text-muted-foreground">No AI models available to this tenant yet. Add one under AI Models.</p>
                )}
                {(modelAccess?.availableModels ?? []).map((m: any) => (
                  <label key={m.id} className="flex items-center gap-3 rounded-md border p-2 text-sm cursor-pointer">
                    <Checkbox
                      checked={selectedModelIds.includes(m.id)}
                      onCheckedChange={(v) => setSelectedModelIds((prev) => v ? [...prev, m.id] : prev.filter((x) => x !== m.id))}
                    />
                    <span className="flex-1 truncate">{m.name}</span>
                    <span className="text-xs text-muted-foreground">{m.modelType}</span>
                  </label>
                ))}
              </div>
              <p className="text-xs text-muted-foreground mt-1">{selectedModelIds.length === 0 ? "Unrestricted (all tenant models)" : `Restricted to ${selectedModelIds.length} model(s)`}</p>
            </div>
            <div>
              <p className="text-sm font-medium mb-2">AI features (tasks)</p>
              <div className="grid grid-cols-2 gap-1.5" data-testid="task-access-list">
                {(taskAccess?.availableTaskTypes ?? []).map((t: string) => (
                  <label key={t} className="flex items-center gap-2 rounded-md border p-1.5 text-xs cursor-pointer">
                    <Checkbox
                      checked={selectedTaskTypes.includes(t)}
                      onCheckedChange={(v) => setSelectedTaskTypes((prev) => v ? [...prev, t] : prev.filter((x) => x !== t))}
                    />
                    <span className="truncate">{t.replace(/_/g, " ")}</span>
                  </label>
                ))}
              </div>
              <p className="text-xs text-muted-foreground mt-1">{selectedTaskTypes.length === 0 ? "Unrestricted (all AI features)" : `Restricted to ${selectedTaskTypes.length} feature(s)`}</p>
            </div>
          </div>
          <div className="flex justify-end gap-2">
            <Button variant="outline" onClick={() => setModelAccessUser(null)}>Cancel</Button>
            <Button
              onClick={() => modelAccessUser && saveAccessMutation.mutate({ userId: modelAccessUser.id, modelIds: selectedModelIds, taskTypes: selectedTaskTypes })}
              disabled={saveAccessMutation.isPending}
              data-testid="save-ai-access"
            >
              {saveAccessMutation.isPending ? "Saving..." : "Save"}
            </Button>
          </div>
        </DialogContent>
      </Dialog>
    </div>
    </RoleGuard>
  );
}
