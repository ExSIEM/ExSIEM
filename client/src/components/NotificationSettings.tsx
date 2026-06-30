import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import { Label } from "@/components/ui/label";
import { Badge } from "@/components/ui/badge";
import { usePushNotifications } from "@/hooks/use-push-notifications";
import { Bell, BellOff, AlertTriangle, Shield, Zap, Globe, User, Server, Volume2, VolumeX, CheckCircle, XCircle } from "lucide-react";

export function NotificationSettings() {
  const {
    isSupported,
    permission,
    preferences,
    requestPermission,
    updatePreferences,
    sendSecurityAlert
  } = usePushNotifications();

  const handleTestNotification = () => {
    sendSecurityAlert('high', 'Test Alert', 'This is a test notification from ExSIEM');
  };

  if (!isSupported) {
    return (
      <Card className="bg-white dark:bg-gray-900 border-gray-200 dark:border-gray-800">
        <CardHeader>
          <CardTitle className="text-gray-900 dark:text-white flex items-center gap-2">
            <BellOff className="h-5 w-5 text-gray-500 dark:text-gray-400" />
            Notifications Not Supported
          </CardTitle>
          <CardDescription>
            Your browser does not support push notifications. Try using a modern browser like Chrome, Firefox, or Edge.
          </CardDescription>
        </CardHeader>
      </Card>
    );
  }

  return (
    <Card className="bg-white dark:bg-gray-900 border-gray-200 dark:border-gray-800">
      <CardHeader>
        <div className="flex items-center justify-between">
          <div>
            <CardTitle className="text-gray-900 dark:text-white flex items-center gap-2">
              <Bell className="h-5 w-5 text-blue-400" />
              Push Notification Settings
            </CardTitle>
            <CardDescription className="mt-1">
              Configure browser notifications for security alerts
            </CardDescription>
          </div>
          <div className="flex items-center gap-2">
            {permission === 'granted' ? (
              <Badge className="bg-green-500/20 text-green-400 border-green-500/30">
                <CheckCircle className="h-3 w-3 mr-1" />
                Enabled
              </Badge>
            ) : permission === 'denied' ? (
              <Badge className="bg-red-500/20 text-red-400 border-red-500/30">
                <XCircle className="h-3 w-3 mr-1" />
                Blocked
              </Badge>
            ) : (
              <Badge className="bg-yellow-500/20 text-yellow-400 border-yellow-500/30">
                <Bell className="h-3 w-3 mr-1" />
                Not Set
              </Badge>
            )}
          </div>
        </div>
      </CardHeader>
      <CardContent className="space-y-6">
        {permission !== 'granted' && (
          <div className="p-4 bg-blue-500/10 border border-blue-500/20 rounded-lg">
            <p className="text-sm text-blue-300 mb-3">
              Enable browser notifications to receive real-time alerts for critical security events.
            </p>
            <Button 
              onClick={requestPermission}
              className="bg-blue-600 hover:bg-blue-700"
              disabled={permission === 'denied'}
            >
              <Bell className="h-4 w-4 mr-2" />
              {permission === 'denied' ? 'Notifications Blocked by Browser' : 'Enable Notifications'}
            </Button>
            {permission === 'denied' && (
              <p className="text-xs text-gray-500 dark:text-gray-400 mt-2">
                To enable notifications, click the lock icon in your browser's address bar and allow notifications.
              </p>
            )}
          </div>
        )}

        <div className="space-y-4">
          <h4 className="text-sm font-medium text-gray-700 dark:text-gray-300">Alert Types</h4>

          <div className="grid gap-4">
            <div className="flex items-center justify-between p-3 bg-gray-100 dark:bg-gray-800/50 rounded-lg">
              <div className="flex items-center gap-3">
                <div className="p-2 bg-red-500/20 rounded-lg">
                  <AlertTriangle className="h-4 w-4 text-red-400" />
                </div>
                <div>
                  <Label className="text-gray-900 dark:text-white">Critical Alerts</Label>
                  <p className="text-xs text-gray-500 dark:text-gray-400">Immediate notifications for critical severity threats</p>
                </div>
              </div>
              <Switch
                checked={preferences.criticalAlerts}
                onCheckedChange={(checked) => updatePreferences({ criticalAlerts: checked })}
                aria-label="Critical alerts notifications"
                disabled={permission !== 'granted'}
              />
            </div>

            <div className="flex items-center justify-between p-3 bg-gray-100 dark:bg-gray-800/50 rounded-lg">
              <div className="flex items-center gap-3">
                <div className="p-2 bg-orange-500/20 rounded-lg">
                  <Shield className="h-4 w-4 text-orange-400" />
                </div>
                <div>
                  <Label className="text-gray-900 dark:text-white">High Severity Threats</Label>
                  <p className="text-xs text-gray-500 dark:text-gray-400">Alerts for high-severity security incidents</p>
                </div>
              </div>
              <Switch
                checked={preferences.highSeverityThreats}
                onCheckedChange={(checked) => updatePreferences({ highSeverityThreats: checked })}
                aria-label="High severity threats notifications"
                disabled={permission !== 'granted'}
              />
            </div>

            <div className="flex items-center justify-between p-3 bg-gray-100 dark:bg-gray-800/50 rounded-lg">
              <div className="flex items-center gap-3">
                <div className="p-2 bg-purple-500/20 rounded-lg">
                  <Zap className="h-4 w-4 text-purple-400" />
                </div>
                <div>
                  <Label className="text-gray-900 dark:text-white">Playbook Executions</Label>
                  <p className="text-xs text-gray-500 dark:text-gray-400">Notify when automated playbooks run</p>
                </div>
              </div>
              <Switch
                checked={preferences.playbookExecutions}
                onCheckedChange={(checked) => updatePreferences({ playbookExecutions: checked })}
                aria-label="Playbook executions notifications"
                disabled={permission !== 'granted'}
              />
            </div>

            <div className="flex items-center justify-between p-3 bg-gray-100 dark:bg-gray-800/50 rounded-lg">
              <div className="flex items-center gap-3">
                <div className="p-2 bg-cyan-500/20 rounded-lg">
                  <Globe className="h-4 w-4 text-cyan-400" />
                </div>
                <div>
                  <Label className="text-gray-900 dark:text-white">Dark Web Alerts</Label>
                  <p className="text-xs text-gray-500 dark:text-gray-400">Alerts when credentials are found on dark web</p>
                </div>
              </div>
              <Switch
                checked={preferences.darkWebAlerts}
                onCheckedChange={(checked) => updatePreferences({ darkWebAlerts: checked })}
                aria-label="Dark web alerts notifications"
                disabled={permission !== 'granted'}
              />
            </div>

            <div className="flex items-center justify-between p-3 bg-gray-100 dark:bg-gray-800/50 rounded-lg">
              <div className="flex items-center gap-3">
                <div className="p-2 bg-yellow-500/20 rounded-lg">
                  <User className="h-4 w-4 text-yellow-400" />
                </div>
                <div>
                  <Label className="text-gray-900 dark:text-white">UEBA Anomalies</Label>
                  <p className="text-xs text-gray-500 dark:text-gray-400">User behavior anomaly detections</p>
                </div>
              </div>
              <Switch
                checked={preferences.uebaAnomalies}
                onCheckedChange={(checked) => updatePreferences({ uebaAnomalies: checked })}
                aria-label="UEBA anomalies notifications"
                disabled={permission !== 'granted'}
              />
            </div>

            <div className="flex items-center justify-between p-3 bg-gray-100 dark:bg-gray-800/50 rounded-lg">
              <div className="flex items-center gap-3">
                <div className="p-2 bg-green-500/20 rounded-lg">
                  <Server className="h-4 w-4 text-green-400" />
                </div>
                <div>
                  <Label className="text-gray-900 dark:text-white">System Health</Label>
                  <p className="text-xs text-gray-500 dark:text-gray-400">Platform health and performance alerts</p>
                </div>
              </div>
              <Switch
                checked={preferences.systemHealth}
                onCheckedChange={(checked) => updatePreferences({ systemHealth: checked })}
                aria-label="System health alerts notifications"
                disabled={permission !== 'granted'}
              />
            </div>
          </div>
        </div>

        <div className="border-t border-gray-700 pt-4">
          <h4 className="text-sm font-medium text-gray-700 dark:text-gray-300 mb-4">Sound Settings</h4>
          <div className="flex items-center justify-between p-3 bg-gray-100 dark:bg-gray-800/50 rounded-lg">
            <div className="flex items-center gap-3">
              <div className="p-2 bg-blue-500/20 rounded-lg">
                {preferences.soundEnabled ? (
                  <Volume2 className="h-4 w-4 text-blue-400" />
                ) : (
                  <VolumeX className="h-4 w-4 text-gray-500 dark:text-gray-400" />
                )}
              </div>
              <div>
                <Label className="text-gray-900 dark:text-white">Notification Sound</Label>
                <p className="text-xs text-gray-500 dark:text-gray-400">Play sound with notifications</p>
              </div>
            </div>
            <Switch
              checked={preferences.soundEnabled}
              onCheckedChange={(checked) => updatePreferences({ soundEnabled: checked })}
              aria-label="Notification sound notifications"
              disabled={permission !== 'granted'}
            />
          </div>
        </div>

        {permission === 'granted' && (
          <div className="border-t border-gray-700 pt-4">
            <Button 
              variant="outline" 
              onClick={handleTestNotification}
              className="border-gray-400 text-gray-700 dark:border-gray-700 dark:text-gray-300"
            >
              <Bell className="h-4 w-4 mr-2" />
              Send Test Notification
            </Button>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
