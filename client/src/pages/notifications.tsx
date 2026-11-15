import { useState, useEffect } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useAuth } from "@/hooks/useAuth";
import { useRole } from "@/hooks/useRole";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { Badge } from "@/components/ui/badge";
import { useToast } from "@/hooks/use-toast";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { apiJson } from "@/lib/queryClient";
import { isUnauthorizedError } from "@/lib/authUtils";
import { formatDateTime } from "@/lib/safeDate";
import {
  Bell,
  Mail,
  MessageSquare,
  Smartphone,
  Webhook,
  Slack,
  Plus,
  Edit,
  Trash2,
  TestTube,
  Check,
  X,
  ArrowLeft
} from "lucide-react";
import { Link } from "wouter";
import SIEMNavigation from "@/components/SIEMNavigation";
import { PageContainer } from "@/components/layout/PageContainer";
import { NotificationSettings } from "@/components/NotificationSettings";

interface NotificationChannel {
  id: string;
  name: string;
  type: "email" | "slack" | "webhook" | "sms" | "push";
  isEnabled: boolean;
  configuration: {
    email?: string;
    slackWebhook?: string;
    webhookUrl?: string;
    phoneNumber?: string;
    /** Twilio — what the SMS sender needs besides the recipient number. */
    accountSid?: string;
    authToken?: string;
    fromNumber?: string;
    deviceToken?: string;
    [key: string]: any;
  };
  testStatus?: "success" | "failed" | "pending";
  lastTestError?: string | null;
  /** The last REAL alert delivery through this channel (not a test). */
  lastDeliveryAt?: string | null;
  lastDeliveryOk?: boolean | null;
  lastDeliveryError?: string | null;
  createdAt: string;
  updatedAt: string;
}

/** `embedded` — rendered as a tab of a combined screen (components/layout/TabbedScreen.tsx): no page header of its own. */
export default function Notifications({ embedded = false }: { embedded?: boolean } = {}) {
  void embedded; // this screen draws no shared page header, so there is nothing to leave out
  const { user } = useAuth();
  const { toast } = useToast();
  const queryClient = useQueryClient();
  // All notification-channel mutations are admin-only server-side; gate the
  // controls so a non-admin sees them disabled with a reason, not a 403 on click.
  const { isAdmin } = useRole();
  const adminOnly = isAdmin ? undefined : "Managing notification channels requires an admin role";
  const [showForm, setShowForm] = useState(false);
  const [editingChannel, setEditingChannel] = useState<NotificationChannel | null>(null);

  // Auth is enforced globally in App.tsx (this route only mounts when
  // authenticated). The old `if (!user) → /api/login` effect fired during the
  // auth-loading window and bounced the page — removed.

  const { data: channels = [] as NotificationChannel[], isLoading, isError: channelsError } = useQuery<NotificationChannel[]>({
    queryKey: ["/api/notification-channels"],
    retry: false,
  });

  const createChannelMutation = useMutation({
    mutationFn: async (channelData: any) => {
      return apiJson("/api/notification-channels", "POST", channelData);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/notification-channels"] });
      setShowForm(false);
      setEditingChannel(null);
      toast({
        title: "Success",
        description: "Notification channel created successfully",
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
        description: error?.message || "Failed to create notification channel",
        variant: "destructive",
      });
    },
  });

  const updateChannelMutation = useMutation({
    mutationFn: async ({ id, ...channelData }: any) => {
      return apiJson(`/api/notification-channels/${id}`, "PATCH", channelData);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/notification-channels"] });
      setShowForm(false);
      setEditingChannel(null);
      toast({
        title: "Success",
        description: "Notification channel updated successfully",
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
        description: error?.message || "Failed to update notification channel",
        variant: "destructive",
      });
    },
  });

  const deleteChannelMutation = useMutation({
    mutationFn: async (id: string) => {
      return apiJson(`/api/notification-channels/${id}`, "DELETE");
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/notification-channels"] });
      toast({
        title: "Success",
        description: "Notification channel deleted successfully",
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
        description: error?.message || "Failed to delete notification channel",
        variant: "destructive",
      });
    },
  });

  const testChannelMutation = useMutation({
    mutationFn: async (id: string) => {
      return apiJson(`/api/notification-channels/${id}/test`, "POST");
    },
    onSuccess: (data: any) => {
      queryClient.invalidateQueries({ queryKey: ["/api/notification-channels"] });
      // The server says what happened — "Push delivered to 2 device(s)",
      // "SMS delivered", "Webhook delivered" — so the toast repeats it rather
      // than a fixed line that read the same for one device and for twenty.
      toast({
        title: "Test Sent",
        description: data?.message ?? "Test notification has been sent",
      });
    },
    onError: (error: any) => {
      toast({
        title: "Test Failed",
        description: error?.message || "Failed to send test notification",
        variant: "destructive",
      });
    },
  });

  const getChannelIcon = (type: string) => {
    switch (type) {
      case "email": return Mail;
      case "slack": return MessageSquare;
      case "webhook": return Webhook;
      case "sms": return Smartphone;
      case "push": return Bell;
      default: return Bell;
    }
  };

  const getChannelTypeName = (type: string) => {
    switch (type) {
      case "email": return "Email";
      case "slack": return "Slack";
      case "webhook": return "Webhook";
      case "sms": return "SMS";
      case "push": return "Mobile Push";
      default: return type;
    }
  };

  if (channelsError) {
    return (
      <div className="text-center py-8 text-red-500">
        <p>Failed to load notifications. Please refresh the page.</p>
      </div>
    );
  }

  if (isLoading) {
    return (
      <div className="flex min-h-[60vh] items-center justify-center">
        <div className="text-center">
          <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-blue-600 mx-auto"></div>
          <p className="mt-4 text-muted-foreground">Loading notification channels...</p>
        </div>
      </div>
    );
  }

  return (
    // Notification-channel management is entirely admin work — every mutation
    // (create/edit/delete/test/toggle) is requireAdmin server-side, and the page is
    // pure channel config with no analyst-only read value. Guarding at analyst let
    // analysts open a page whose every control 403s; match the server at admin.
    <RoleGuard minimum="admin" fallback="page">
    <div>
      {/* Header */}
      <header className="border-b border-border bg-background/80 backdrop-blur shadow-sm">
        <div className="container mx-auto px-4 py-4 flex justify-between items-center">
          <div className="flex items-center space-x-4">
            <Button variant="ghost" size="sm" onClick={() => window.history.back()}>
              <ArrowLeft className="h-4 w-4 mr-2" />
              Back to Home
            </Button>
            <div className="flex items-center space-x-2">
              <Bell className="h-8 w-8 text-yellow-600" />
              <h1 className="text-2xl font-bold text-foreground">
                Notification Channels
              </h1>
            </div>
          </div>
          <Button
            onClick={() => setShowForm(true)}
            disabled={!isAdmin}
            title={adminOnly}
            className="bg-yellow-600 hover:bg-yellow-700 text-yellow-950 font-medium"
          >
            <Plus className="h-4 w-4 mr-2" />
            Add Channel
          </Button>
        </div>
      </header>

      <PageContainer wide>
        {/* Browser Push Notifications */}
        <div className="mb-8">
          <NotificationSettings />
        </div>

        {/* Overview */}
        <div className="mb-8">
          <h2 className="text-lg font-semibold text-foreground mb-2">
            Notification Channels
          </h2>
          <p className="text-foreground/80">
            Configure additional notification channels to receive security alerts and system notifications via email, Slack, SMS, mobile push, or webhooks.
          </p>
        </div>

        {/* Channels Grid */}
        <div className="grid md:grid-cols-2 lg:grid-cols-3 gap-6">
          {channels.map((channel: NotificationChannel) => {
            const IconComponent = getChannelIcon(channel.type);
            return (
              <Card key={channel.id} className="relative">
                <CardHeader className="pb-3">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center space-x-2">
                      <div className="w-8 h-8 rounded-lg bg-yellow-100 dark:bg-yellow-900/20 flex items-center justify-center">
                        <IconComponent className="h-4 w-4 text-yellow-600" />
                      </div>
                      <div>
                        <CardTitle className="text-lg">{channel.name}</CardTitle>
                        <Badge variant={channel.isEnabled ? "default" : "secondary"}>
                          {getChannelTypeName(channel.type)}
                        </Badge>
                      </div>
                    </div>
                    <Switch
                      checked={channel.isEnabled}
                      onCheckedChange={(enabled) => {
                        updateChannelMutation.mutate({
                          id: channel.id,
                          isEnabled: enabled
                        });
                      }}
                      aria-label={`${channel.isEnabled ? 'Disable' : 'Enable'} ${channel.name || getChannelTypeName(channel.type)} channel`}
                    />
                  </div>
                </CardHeader>
                <CardContent>
                  <div className="space-y-3">
                    <div className="text-sm text-muted-foreground">
                      {channel.type === "email" && `Email: ${channel.configuration.email}`}
                      {channel.type === "slack" && "Slack webhook configured"}
                      {channel.type === "webhook" && `URL: ${channel.configuration.webhookUrl}`}
                      {channel.type === "sms" && `Phone: ${channel.configuration.phoneNumber}${channel.configuration.fromNumber ? ` · from ${channel.configuration.fromNumber}` : " · Twilio sender not configured"}`}
                      {channel.type === "push" && "Mobile device configured"}
                    </div>

                    {/* The last REAL delivery, beside the last test: a test can
                        pass on Monday and the webhook be revoked on Tuesday. */}
                    <div className="flex items-center space-x-1" data-testid="channel-last-delivery">
                      {channel.lastDeliveryOk === true ? (
                        <Check className="h-4 w-4 text-green-600" />
                      ) : channel.lastDeliveryOk === false ? (
                        <X className="h-4 w-4 text-red-600" />
                      ) : (
                        <Bell className="h-4 w-4 text-muted-foreground" />
                      )}
                      <span className="text-sm text-muted-foreground">
                        {channel.lastDeliveryOk === true
                          ? `Last alert delivered ${formatDateTime(channel.lastDeliveryAt)}`
                          : channel.lastDeliveryOk === false
                            ? `Last alert delivery FAILED ${formatDateTime(channel.lastDeliveryAt)}${channel.lastDeliveryError ? ` — ${channel.lastDeliveryError}` : ""}`
                            : "No alert has been delivered through this channel yet"}
                      </span>
                    </div>

                    {channel.testStatus && (
                      <div className="flex items-center space-x-1">
                        {channel.testStatus === "success" ? (
                          <Check className="h-4 w-4 text-green-600" />
                        ) : channel.testStatus === "failed" ? (
                          <X className="h-4 w-4 text-red-600" />
                        ) : (
                          <div className="w-4 h-4 animate-spin border-2 border-blue-600 border-t-transparent rounded-full" />
                        )}
                        <span className="text-sm text-muted-foreground">
                          Last test: {channel.testStatus}
                          {channel.testStatus === "failed" && channel.lastTestError
                            ? ` — ${channel.lastTestError}`
                            : ""}
                        </span>
                      </div>
                    )}

                    <div className="flex space-x-2">
                      <Button
                        size="sm"
                        variant="outline"
                        onClick={() => {
                          setEditingChannel(channel);
                          setShowForm(true);
                        }}
                        disabled={!isAdmin}
                        title={adminOnly}
                      >
                        <Edit className="h-3 w-3 mr-1" />
                        Edit
                      </Button>
                      <Button
                        size="sm"
                        variant="outline"
                        onClick={() => testChannelMutation.mutate(channel.id)}
                        disabled={testChannelMutation.isPending || !isAdmin}
                        title={adminOnly}
                      >
                        <TestTube className="h-3 w-3 mr-1" />
                        Test
                      </Button>
                      <Button
                        size="sm"
                        variant="outline"
                        onClick={() => { if (confirm(`Delete notification channel "${channel.name}"? This cannot be undone.`)) deleteChannelMutation.mutate(channel.id); }}
                        disabled={deleteChannelMutation.isPending || !isAdmin}
                        title={adminOnly}
                        className="text-red-600 hover:text-red-700"
                      >
                        <Trash2 className="h-3 w-3" />
                      </Button>
                    </div>
                  </div>
                </CardContent>
              </Card>
            );
          })}
        </div>

        {/* Empty State */}
        {channels.length === 0 && (
          <Card className="text-center py-12">
            <CardContent>
              <Bell className="h-12 w-12 text-muted-foreground mx-auto mb-4" />
              <h3 className="text-lg font-semibold text-foreground mb-2">
                No notification channels configured
              </h3>
              <p className="text-muted-foreground mb-4">
                Add your first notification channel to receive security alerts and system notifications.
              </p>
              <Button onClick={() => setShowForm(true)}>
                <Plus className="h-4 w-4 mr-2" />
                Add Notification Channel
              </Button>
            </CardContent>
          </Card>
        )}
      </PageContainer>

      {/* Channel Form Modal */}
      {showForm && (
        <NotificationChannelForm
          channel={editingChannel}
          onClose={() => {
            setShowForm(false);
            setEditingChannel(null);
          }}
          onSubmit={(data) => {
            if (editingChannel) {
              updateChannelMutation.mutate({ ...data, id: editingChannel.id });
            } else {
              createChannelMutation.mutate(data);
            }
          }}
          isSubmitting={createChannelMutation.isPending || updateChannelMutation.isPending}
        />
      )}
    </div>
    </RoleGuard>
  );
}

// Notification Channel Form Component
function NotificationChannelForm({
  channel,
  onClose,
  onSubmit,
  isSubmitting
}: {
  channel?: NotificationChannel | null;
  onClose: () => void;
  onSubmit: (data: any) => void;
  isSubmitting: boolean;
}) {
  const [formData, setFormData] = useState({
    name: channel?.name || "",
    type: channel?.type || "email",
    isEnabled: channel?.isEnabled ?? true,
    configuration: channel?.configuration || {}
  });

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    onSubmit(formData);
  };

  return (
    <div className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-50">
      <Card className="w-full max-w-md mx-4">
        <CardHeader>
          <CardTitle>
            {channel ? "Edit Notification Channel" : "Add Notification Channel"}
          </CardTitle>
        </CardHeader>
        <CardContent>
          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <Label htmlFor="name">Channel Name</Label>
              <Input
                id="name"
                value={formData.name}
                onChange={(e) => setFormData({ ...formData, name: e.target.value })}
                placeholder="e.g., Security Team Email"
                required
              />
            </div>

            <div>
              <Label htmlFor="type">Channel Type</Label>
              <Select 
                value={formData.type} 
                onValueChange={(value) => setFormData({ ...formData, type: value as any })}
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="email">Email</SelectItem>
                  <SelectItem value="slack">Slack</SelectItem>
                  <SelectItem value="webhook">Webhook</SelectItem>
                  <SelectItem value="sms">SMS</SelectItem>
                  <SelectItem value="push">Mobile Push</SelectItem>
                </SelectContent>
              </Select>
            </div>

            {/* Type-specific configuration */}
            {formData.type === "email" && (
              <div>
                <Label htmlFor="email">Email Address</Label>
                <Input
                  id="email"
                  type="email"
                  value={formData.configuration.email || ""}
                  onChange={(e) => setFormData({
                    ...formData,
                    configuration: { ...formData.configuration, email: e.target.value }
                  })}
                  placeholder="security@company.com"
                  required
                />
              </div>
            )}

            {formData.type === "slack" && (
              <div>
                <Label htmlFor="slackWebhook">Slack Webhook URL</Label>
                <Input
                  id="slackWebhook"
                  value={formData.configuration.slackWebhook || ""}
                  onChange={(e) => setFormData({
                    ...formData,
                    configuration: { ...formData.configuration, slackWebhook: e.target.value }
                  })}
                  placeholder="https://hooks.slack.com/services/..."
                  required
                />
              </div>
            )}

            {formData.type === "webhook" && (
              <div>
                <Label htmlFor="webhookUrl">Webhook URL</Label>
                <Input
                  id="webhookUrl"
                  value={formData.configuration.webhookUrl || ""}
                  onChange={(e) => setFormData({
                    ...formData,
                    configuration: { ...formData.configuration, webhookUrl: e.target.value }
                  })}
                  placeholder="https://api.example.com/webhooks/alerts"
                  required
                />
              </div>
            )}

            {formData.type === "sms" && (
              <>
                {/* The SMS sender is Twilio, which needs the account, its auth
                    token and a sending number as well as the recipient. The
                    form used to collect the recipient only, so every SMS
                    channel it created was refused by the sender on every alert. */}
                <div>
                  <Label htmlFor="phoneNumber">Recipient Phone Number</Label>
                  <Input
                    id="phoneNumber"
                    value={formData.configuration.phoneNumber || ""}
                    onChange={(e) => setFormData({
                      ...formData,
                      configuration: { ...formData.configuration, phoneNumber: e.target.value }
                    })}
                    placeholder="+1234567890"
                    required
                  />
                </div>
                <div>
                  <Label htmlFor="accountSid">Twilio Account SID</Label>
                  <Input
                    id="accountSid"
                    value={formData.configuration.accountSid || ""}
                    onChange={(e) => setFormData({
                      ...formData,
                      configuration: { ...formData.configuration, accountSid: e.target.value }
                    })}
                    placeholder="ACxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
                    required
                  />
                </div>
                <div>
                  <Label htmlFor="authToken">Twilio Auth Token</Label>
                  <Input
                    id="authToken"
                    type="password"
                    autoComplete="off"
                    value={formData.configuration.authToken || ""}
                    onChange={(e) => setFormData({
                      ...formData,
                      configuration: { ...formData.configuration, authToken: e.target.value }
                    })}
                    placeholder={channel ? "•••••••• (unchanged unless you type a new one)" : "Auth token"}
                    required={!channel}
                  />
                </div>
                <div>
                  <Label htmlFor="fromNumber">Twilio Sending Number</Label>
                  <Input
                    id="fromNumber"
                    value={formData.configuration.fromNumber || ""}
                    onChange={(e) => setFormData({
                      ...formData,
                      configuration: { ...formData.configuration, fromNumber: e.target.value }
                    })}
                    placeholder="+1987654321"
                    required
                  />
                </div>
              </>
            )}

            <div className="flex items-center space-x-2">
              <Switch
                id="enabled"
                checked={formData.isEnabled}
                onCheckedChange={(checked) => setFormData({ ...formData, isEnabled: checked })}
              />
              <Label htmlFor="enabled">Enable this channel</Label>
            </div>

            <div className="flex space-x-2 pt-4">
              <Button type="button" variant="outline" onClick={onClose} className="flex-1">
                Cancel
              </Button>
              <Button type="submit" disabled={isSubmitting} className="flex-1">
                {isSubmitting ? "Saving..." : channel ? "Update" : "Create"}
              </Button>
            </div>
          </form>
        </CardContent>
      </Card>
    </div>
  );
}