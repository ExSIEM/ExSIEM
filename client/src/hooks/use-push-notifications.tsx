import { useState, useEffect, useCallback } from 'react';
import { useToast } from '@/hooks/use-toast';

interface NotificationPreferences {
  criticalAlerts: boolean;
  highSeverityThreats: boolean;
  playbookExecutions: boolean;
  darkWebAlerts: boolean;
  uebaAnomalies: boolean;
  systemHealth: boolean;
  soundEnabled: boolean;
}

const DEFAULT_PREFERENCES: NotificationPreferences = {
  criticalAlerts: true,
  highSeverityThreats: true,
  playbookExecutions: false,
  darkWebAlerts: true,
  uebaAnomalies: true,
  systemHealth: false,
  soundEnabled: true,
};

export function usePushNotifications() {
  const [isSupported, setIsSupported] = useState(false);
  const [permission, setPermission] = useState<NotificationPermission>('default');
  const [preferences, setPreferences] = useState<NotificationPreferences>(DEFAULT_PREFERENCES);
  const { toast } = useToast();

  useEffect(() => {
    if ('Notification' in window) {
      setIsSupported(true);
      setPermission(Notification.permission);
    }

    const savedPrefs = localStorage.getItem('notificationPreferences');
    if (savedPrefs) {
      try { setPreferences(JSON.parse(savedPrefs)); } catch { localStorage.removeItem('notificationPreferences'); }
    }
  }, []);

  const requestPermission = useCallback(async () => {
    if (!isSupported) {
      toast({
        title: "Notifications Not Supported",
        description: "Your browser doesn't support push notifications",
        variant: "destructive"
      });
      return false;
    }

    try {
      const result = await Notification.requestPermission();
      setPermission(result);

      if (result === 'granted') {
        toast({
          title: "Notifications Enabled",
          description: "You'll now receive alerts for critical security events"
        });
        return true;
      } else {
        toast({
          title: "Notifications Denied",
          description: "You won't receive browser alerts for security events",
          variant: "destructive"
        });
        return false;
      }
    } catch (error) {
      console.error('Error requesting notification permission:', error);
      return false;
    }
  }, [isSupported, toast]);

  const sendNotification = useCallback((
    title: string,
    options?: {
      body?: string;
      icon?: string;
      tag?: string;
      data?: any;
      requireInteraction?: boolean;
      silent?: boolean;
      onClick?: () => void;
    }
  ) => {
    if (!isSupported || permission !== 'granted') {
      return null;
    }

    try {
      const notification = new Notification(title, {
        body: options?.body,
        icon: options?.icon || '/favicon.ico',
        tag: options?.tag,
        data: options?.data,
        requireInteraction: options?.requireInteraction ?? false,
        silent: options?.silent ?? !preferences.soundEnabled,
      });

      notification.onclick = (event) => {
        event.preventDefault();
        window.focus();
        if (options?.onClick) {
          options.onClick();
        }
        notification.close();
      };

      return notification;
    } catch (error) {
      console.error('Error sending notification:', error);
      return null;
    }
  }, [isSupported, permission, preferences.soundEnabled]);

  const sendSecurityAlert = useCallback((
    severity: 'critical' | 'high' | 'medium' | 'low',
    title: string,
    description: string,
    options?: { offenseId?: string; onClick?: () => void }
  ) => {
    if (severity === 'critical' && !preferences.criticalAlerts) return;
    if (severity === 'high' && !preferences.highSeverityThreats) return;

    const severityIcons = {
      critical: '🚨',
      high: '⚠️',
      medium: '🔔',
      low: 'ℹ️'
    };

    return sendNotification(`${severityIcons[severity]} ${title}`, {
      body: description,
      tag: options?.offenseId || `security-${Date.now()}`,
      requireInteraction: severity === 'critical',
      onClick: options?.onClick,
    });
  }, [sendNotification, preferences]);

  const sendPlaybookNotification = useCallback((
    playbookName: string,
    status: 'started' | 'completed' | 'failed',
    details?: string
  ) => {
    if (!preferences.playbookExecutions) return;

    const statusEmoji = {
      started: '▶️',
      completed: '✅',
      failed: '❌'
    };

    return sendNotification(`${statusEmoji[status]} Playbook ${status}: ${playbookName}`, {
      body: details || `Automated response playbook has ${status}`,
      tag: `playbook-${Date.now()}`,
    });
  }, [sendNotification, preferences]);

  const sendDarkWebAlert = useCallback((
    alertType: string,
    matchedData: string,
    source?: string
  ) => {
    if (!preferences.darkWebAlerts) return;

    return sendNotification(`🕵️ Dark Web Alert: ${alertType}`, {
      body: `Found: ${matchedData}${source ? ` on ${source}` : ''}`,
      tag: `darkweb-${Date.now()}`,
      requireInteraction: true,
    });
  }, [sendNotification, preferences]);

  const sendUebaAlert = useCallback((
    entityType: string,
    entityName: string,
    riskScore: number,
    anomalyType: string
  ) => {
    if (!preferences.uebaAnomalies) return;

    return sendNotification(`👤 UEBA Anomaly Detected`, {
      body: `${entityType}: ${entityName} - ${anomalyType} (Risk: ${riskScore})`,
      tag: `ueba-${Date.now()}`,
      requireInteraction: riskScore > 80,
    });
  }, [sendNotification, preferences]);

  const sendSystemHealthAlert = useCallback((
    component: string,
    status: 'warning' | 'critical' | 'recovered',
    message: string
  ) => {
    if (!preferences.systemHealth) return;

    const statusEmoji = {
      warning: '⚠️',
      critical: '🔴',
      recovered: '✅'
    };

    return sendNotification(`${statusEmoji[status]} System: ${component}`, {
      body: message,
      tag: `system-${component}`,
    });
  }, [sendNotification, preferences]);

  const updatePreferences = useCallback((newPrefs: Partial<NotificationPreferences>) => {
    const updated = { ...preferences, ...newPrefs };
    setPreferences(updated);
    localStorage.setItem('notificationPreferences', JSON.stringify(updated));
  }, [preferences]);

  return {
    isSupported,
    permission,
    preferences,
    requestPermission,
    sendNotification,
    sendSecurityAlert,
    sendPlaybookNotification,
    sendDarkWebAlert,
    sendUebaAlert,
    sendSystemHealthAlert,
    updatePreferences,
  };
}
