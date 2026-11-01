import { useState, useEffect, useCallback } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { useLocation } from "wouter";
import { apiJson, tenantHeaders } from "@/lib/queryClient";
import { base64UrlToBytes, isIosDevice, pushSubscriptionVerdict } from "@shared/pushSubscriptionState";
import { useToast } from "@/hooks/use-toast";
import { useWebSocket } from "@/hooks/use-websocket";
import { useRole } from "@/hooks/useRole";
import { visibleQuickActions } from "@/lib/quickActions";
import {
  ShieldAlert,
  AlertTriangle,
  Activity,
  Heart,
  Bell,
  BellOff,
  BellRing,
  List,
  Swords,
  BookOpen,
  MoreHorizontal,
  CheckCircle,
  ChevronRight,
  Wifi,
  WifiOff,
  RefreshCw,
  Download,
  Share2,
  X,
  type LucideIcon,
} from "lucide-react";

// ── Types ────────────────────────────────────────────────────────────────────

interface Alert {
  id: string;
  title: string;
  severity: "critical" | "high" | "medium" | "low";
  status: string;
  createdAt: string;
  source?: string;
  category?: string;
}

interface DashboardMetrics {
  criticalAlerts: number;
  activeOffenses: number;
  threatScore: number;
  systemHealth: number;
}

type NavTab = "dashboard" | "alerts" | "offenses" | "soar" | "more";

// ── Helpers ──────────────────────────────────────────────────────────────────

const severityColors: Record<string, string> = {
  critical: "#dc2626",
  high: "#ea580c",
  medium: "#ca8a04",
  low: "#16a34a",
};

const severityBg: Record<string, string> = {
  critical: "rgba(220,38,38,0.15)",
  high: "rgba(234,88,12,0.15)",
  medium: "rgba(202,138,4,0.15)",
  low: "rgba(22,163,74,0.15)",
};

function timeAgo(dateStr: string): string {
  const ts = new Date(dateStr).getTime();
  if (!Number.isFinite(ts)) return "unknown";
  const diff = Date.now() - ts;
  if (diff < 0) return "just now";
  const mins = Math.floor(diff / 60000);
  if (mins < 1) return "just now";
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  return `${Math.floor(hrs / 24)}d ago`;
}

// ── Sub-components ───────────────────────────────────────────────────────────

function StatCard({
  label,
  value,
  color,
  icon: Icon,
}: {
  label: string;
  value: number | string;
  color: string;
  icon: LucideIcon;
}) {
  return (
    <div
      style={{
        flex: "1 1 0",
        minWidth: 0,
        background: "#1e293b",
        borderRadius: 12,
        padding: "12px 8px",
        display: "flex",
        flexDirection: "column",
        alignItems: "center",
        gap: 4,
        border: `1px solid ${color}33`,
      }}
    >
      <Icon size={20} color={color} />
      <span style={{ fontSize: 22, fontWeight: 700, color, lineHeight: 1.1 }}>
        {value}
      </span>
      <span style={{ fontSize: 10, color: "#94a3b8", textAlign: "center", lineHeight: 1.2 }}>
        {label}
      </span>
    </div>
  );
}

const MOBILE_QUICK_ACTION_STYLE: Record<string, { icon: LucideIcon; color: string }> = {
  ack: { icon: CheckCircle, color: "#22c55e" },
  offense: { icon: AlertTriangle, color: "#ea580c" },
  logs: { icon: List, color: "#3b82f6" },
  playbook: { icon: BookOpen, color: "#a855f7" },
};

function QuickActionButton({
  label,
  icon: Icon,
  color,
  onClick,
}: {
  label: string;
  icon: LucideIcon;
  color: string;
  onClick: () => void;
}) {
  return (
    <button
      onClick={onClick}
      style={{
        flex: "1 1 calc(50% - 6px)",
        minWidth: 0,
        minHeight: 64,
        background: "#1e293b",
        border: `1px solid ${color}44`,
        borderRadius: 12,
        color: "#f1f5f9",
        display: "flex",
        flexDirection: "column",
        alignItems: "center",
        justifyContent: "center",
        gap: 6,
        fontSize: 12,
        fontWeight: 600,
        cursor: "pointer",
        padding: "12px 8px",
        touchAction: "manipulation",
      }}
    >
      <Icon size={22} color={color} />
      {label}
    </button>
  );
}

function AlertRow({
  alert,
  acknowledged,
  onAcknowledge,
}: {
  alert: Alert;
  // Owned by the parent so a failed acknowledge can put the row back.
  acknowledged: boolean;
  onAcknowledge: (id: string) => void;
}) {
  const color = severityColors[alert.severity] || "#94a3b8";
  const bg = severityBg[alert.severity] || "rgba(148,163,184,0.1)";

  if (acknowledged) return null;

  return (
    <div
      style={{
        background: "#1e293b",
        borderRadius: 10,
        padding: "10px 12px",
        display: "flex",
        alignItems: "center",
        gap: 10,
        borderLeft: `3px solid ${color}`,
      }}
    >
      <div
        style={{
          background: bg,
          borderRadius: 6,
          padding: "3px 7px",
          fontSize: 10,
          fontWeight: 700,
          color,
          textTransform: "uppercase",
          whiteSpace: "nowrap",
          flexShrink: 0,
        }}
      >
        {alert.severity}
      </div>
      <div style={{ flex: 1, minWidth: 0 }}>
        <div
          style={{
            fontSize: 13,
            fontWeight: 600,
            color: "#f1f5f9",
            overflow: "hidden",
            textOverflow: "ellipsis",
            whiteSpace: "nowrap",
          }}
        >
          {alert.title}
        </div>
        <div style={{ fontSize: 11, color: "#64748b", marginTop: 2 }}>
          {alert.source || "System"} · {timeAgo(alert.createdAt)}
        </div>
      </div>
      <button
        onClick={() => onAcknowledge(alert.id)}
        style={{
          background: "rgba(34,197,94,0.15)",
          border: "1px solid rgba(34,197,94,0.3)",
          borderRadius: 8,
          color: "#22c55e",
          padding: "6px 10px",
          fontSize: 11,
          fontWeight: 600,
          cursor: "pointer",
          whiteSpace: "nowrap",
          flexShrink: 0,
          minHeight: 44,
          touchAction: "manipulation",
        }}
      >
        ACK
      </button>
    </div>
  );
}

function BottomNav({
  active,
  onChange,
}: {
  active: NavTab;
  onChange: (tab: NavTab) => void;
}) {
  // The SOAR tab opens /soar-playbooks, a content-developer page: shown to an
  // analyst it led to "Access Restricted", the same dead end as Run Playbook.
  const { canAccess } = useRole();
  const tabs: { id: NavTab; label: string; icon: LucideIcon }[] = ([
    { id: "dashboard", label: "Dashboard", icon: Activity },
    { id: "alerts", label: "Alerts", icon: Bell },
    { id: "offenses", label: "Offenses", icon: AlertTriangle },
    { id: "soar", label: "SOAR", icon: BookOpen },
    { id: "more", label: "More", icon: MoreHorizontal },
  ] as const).filter((t) => t.id !== "soar" || canAccess("content_developer"));

  return (
    <nav
      style={{
        position: "fixed",
        bottom: 0,
        left: 0,
        right: 0,
        background: "#0f172a",
        borderTop: "1px solid #1e293b",
        display: "flex",
        alignItems: "stretch",
        height: 60,
        zIndex: 100,
        paddingBottom: "env(safe-area-inset-bottom)",
      }}
    >
      {tabs.map((tab) => {
        const isActive = active === tab.id;
        const color = isActive ? "#dc2626" : "#64748b";
        return (
          <button
            key={tab.id}
            onClick={() => onChange(tab.id)}
            style={{
              flex: 1,
              display: "flex",
              flexDirection: "column",
              alignItems: "center",
              justifyContent: "center",
              gap: 3,
              background: "transparent",
              border: "none",
              cursor: "pointer",
              color,
              fontSize: 10,
              fontWeight: isActive ? 700 : 400,
              minHeight: 44,
              touchAction: "manipulation",
            }}
          >
            <tab.icon size={20} color={color} />
            {tab.label}
          </button>
        );
      })}
    </nav>
  );
}

// ── Main Component ───────────────────────────────────────────────────────────

// "stale": the browser holds a subscription the server can no longer deliver to
// (its signing key changed, or it dropped the endpoint). Shown with the reason
// and a Re-enable action, never as "enabled".
type NotifState = "unknown" | "granted" | "denied" | "requesting" | "unsupported" | "insecure" | "stale";

/**
 * Can push possibly work here? (B54-UX-006)
 *
 * Service workers and the Push API are secure-context features. On a phone
 * that reached ExSIEM over plain HTTP — the state a QR code generated from an
 * http:// origin produces — `navigator.serviceWorker` is simply absent, so
 * "Enable Offense Alerts" used to render as an ordinary call to action and
 * then fail into "unknown" with nothing said. The page can know that in
 * advance and say why instead.
 */
function pushPrerequisites(): { ok: boolean; reason: NotifState } {
  if (typeof window !== "undefined" && window.isSecureContext === false) {
    return { ok: false, reason: "insecure" };
  }
  if (!("Notification" in window) || !("serviceWorker" in navigator)) {
    return { ok: false, reason: "unsupported" };
  }
  return { ok: true, reason: "unknown" };
}

/**
 * navigator.serviceWorker.ready never settles when no worker registers (a
 * blocked script, a private window, a failed install), and "Enable Offense
 * Alerts" then sat on "Requesting…" for good. Ten seconds, then say so.
 */
function serviceWorkerReady(ms = 10_000): Promise<ServiceWorkerRegistration> {
  return Promise.race([
    navigator.serviceWorker.ready,
    new Promise<never>((_, reject) => setTimeout(
      () => reject(new Error("The app's service worker did not start — reload the app and try again.")), ms)),
  ]);
}

async function fetchVapidPublicKey(): Promise<string | null> {
  try {
    const r = await fetch("/api/push/vapid-public-key", { headers: tenantHeaders() });
    const j = await r.json();
    return typeof j?.publicKey === "string" && j.publicKey ? j.publicKey : null;
  } catch {
    return null;
  }
}

interface PushStatus { subscribed: boolean; count: number; endpoints: string[] | null; publicKey: string | null }

/** What the server holds for this user, or null when it could not be asked (nothing is invented from a failed request). */
async function fetchPushStatus(): Promise<PushStatus | null> {
  try {
    const r = await fetch("/api/push/status", { headers: tenantHeaders(), credentials: "include" });
    if (!r.ok) return null;
    const j = await r.json();
    return {
      subscribed: !!j?.subscribed,
      count: Number(j?.count ?? 0),
      endpoints: Array.isArray(j?.endpoints) ? j.endpoints.map(String) : null,
      publicKey: typeof j?.publicKey === "string" && j.publicKey ? j.publicKey : null,
    };
  } catch {
    return null;
  }
}

async function subscribeToPush(prefetchedKey?: string | null): Promise<boolean> {
  if (!("Notification" in window) || !("serviceWorker" in navigator)) return false;

  const reg = await serviceWorkerReady();
  if (!reg.pushManager) return false;

  // The key was fetched when the page loaded (the prefetch effect below): iOS
  // honours subscribe() only inside the tap's activation window, and a network
  // round trip spent here exhausted it on a slow link.
  const publicKey = prefetchedKey || (await fetchVapidPublicKey());
  if (!publicKey) return false;
  const appKey = base64UrlToBytes(publicKey);

  const sub = await reg.pushManager.subscribe({
    userVisibleOnly: true,
    applicationServerKey: appKey,
  });

  const res = await fetch("/api/push/subscribe", {
    method: "POST",
    headers: tenantHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify(sub.toJSON()),
    credentials: "include",
  });
  // fetch() does not throw on 4xx/5xx — a rejected subscription (bad tenant
  // context, the SSRF guard refusing the endpoint, a DB error) used to be
  // reported as a successful "Offense alerts enabled", so an on-call analyst
  // believed this device would page them for a critical offense when the
  // server had saved nothing at all.
  return res.ok;
}

async function unsubscribeFromPush(): Promise<boolean> {
  const reg = await serviceWorkerReady();
  const sub = await reg.pushManager.getSubscription();
  if (!sub) return true;
  await fetch("/api/push/unsubscribe", {
    method: "DELETE",
    headers: tenantHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify({ endpoint: sub.endpoint }),
    credentials: "include",
  });
  await sub.unsubscribe();
  return true;
}

export default function MobileDashboard() {
  const [activeTab, setActiveTab] = useState<NavTab>("dashboard");
  const [, navigate] = useLocation();
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const { isConnected } = useWebSocket();
  // Run Playbook opens a content-developer page; an analyst got "Access
  // Restricted" from it. Each action is shown only to a role its page admits.
  const { canAccess } = useRole();
  const quickActions = visibleQuickActions("mobile", canAccess);

  // Push notification state
  const [notifState, setNotifState] = useState<NotifState>("unknown");
  const [notifLoading, setNotifLoading] = useState(false);

  // Install prompt state
  const [installPrompt, setInstallPrompt] = useState<any>(null);
  const [showInstallBanner, setShowInstallBanner] = useState(false);
  // The key the server signs with, fetched ahead of the tap that subscribes.
  const [serverKey, setServerKey] = useState<string | null>(null);
  const [staleReason, setStaleReason] = useState<string>("");
  // iOS never fires beforeinstallprompt, so an iPhone in Safari is told how to
  // install by hand — alerts only work in the installed app there.
  const [iosNeedsInstall] = useState(() => {
    const standalone = window.matchMedia("(display-mode: standalone)").matches || (navigator as any).standalone === true;
    return !standalone && isIosDevice(navigator.userAgent, navigator.platform || "", navigator.maxTouchPoints || 0);
  });

  useEffect(() => {
    // Preflight BEFORE reading Notification.permission: over plain HTTP the API
    // may exist while the capability behind it does not, which is how the
    // enable button used to appear on a page where it could never succeed.
    const pre = pushPrerequisites();
    if (!pre.ok) {
      setNotifState(pre.reason);
      return;
    }
    const perm = Notification.permission;
    if (perm === "granted") {
      // A browser subscription is not an enabled device: it has to be bound to
      // the key the server signs with NOW and still be on the server's list.
      // With VAPID keys unset the server mints a new pair at every boot, so a
      // restart used to turn every subscribed phone into one that showed
      // "enabled" while every send to it failed. Both are checked, and a stale
      // one says why and offers Re-enable.
      serviceWorkerReady()
        .then(async (reg) => {
          const sub = await reg.pushManager?.getSubscription();
          if (!sub) { setNotifState("unknown"); return; }
          const status = await fetchPushStatus();
          if (status?.publicKey) setServerKey(status.publicKey);
          const verdict = pushSubscriptionVerdict({
            endpoint: sub.endpoint,
            browserKey: sub.options.applicationServerKey,
            serverKey: status?.publicKey ?? null,
            registeredEndpoints: status?.endpoints ?? null,
          });
          setStaleReason(verdict.reason ?? "");
          setNotifState(verdict.state === "enabled" ? "granted" : verdict.state === "stale" ? "stale" : "unknown");
        })
        .catch(() => setNotifState("unknown"));
    } else if (perm === "denied") {
      setNotifState("denied");
    } else {
      setNotifState("unknown");
    }
  }, []);

  // Fetch the server's key before any tap, so the tap's activation window is
  // spent on requestPermission() and subscribe() alone (iOS enforces it).
  useEffect(() => {
    if (!pushPrerequisites().ok) return;
    let cancelled = false;
    fetchVapidPublicKey().then((k) => { if (!cancelled && k) setServerKey(k); }, () => { /* the tap will fetch it */ });
    return () => { cancelled = true; };
  }, []);

  useEffect(() => {
    const handler = (e: Event) => {
      e.preventDefault();
      setInstallPrompt(e);
      const isStandalone = window.matchMedia("(display-mode: standalone)").matches;
      if (!isStandalone) setShowInstallBanner(true);
    };
    window.addEventListener("beforeinstallprompt", handler);
    return () => window.removeEventListener("beforeinstallprompt", handler);
  }, []);

  const handleEnableNotifications = useCallback(async () => {
    if (notifLoading) return;
    const pre = pushPrerequisites();
    if (!pre.ok) { setNotifState(pre.reason); return; }
    setNotifLoading(true);
    try {
      const perm = await Notification.requestPermission();
      if (perm !== "granted") {
        setNotifState("denied");
        return;
      }
      const ok = await subscribeToPush(serverKey);
      setNotifState(ok ? "granted" : "unknown");
      if (ok) setStaleReason("");
      if (!ok) {
        toast({
          title: "Could not enable notifications",
          description: "The server did not confirm the subscription. Please try again.",
          variant: "destructive",
        });
      }
    } catch {
      setNotifState("unknown");
      toast({
        title: "Could not enable notifications",
        description: "Something went wrong while subscribing. Please try again.",
        variant: "destructive",
      });
    } finally {
      setNotifLoading(false);
    }
  }, [notifLoading, toast, serverKey]);

  // A stale subscription is replaced, not repaired: drop the browser's and the
  // server's copy, then subscribe afresh under the key the server signs with.
  const handleReenableNotifications = useCallback(async () => {
    if (notifLoading) return;
    setNotifLoading(true);
    try {
      await unsubscribeFromPush();
      const ok = await subscribeToPush(serverKey);
      setNotifState(ok ? "granted" : "unknown");
      if (ok) setStaleReason("");
      else {
        toast({
          title: "Could not re-enable notifications",
          description: "The server did not confirm the new subscription. Please try again.",
          variant: "destructive",
        });
      }
    } catch {
      setNotifState("unknown");
      toast({
        title: "Could not re-enable notifications",
        description: "Something went wrong while subscribing. Please try again.",
        variant: "destructive",
      });
    } finally {
      setNotifLoading(false);
    }
  }, [notifLoading, serverKey, toast]);

  const handleDisableNotifications = useCallback(async () => {
    if (notifLoading) return;
    setNotifLoading(true);
    try {
      await unsubscribeFromPush();
      setNotifState("unknown");
    } catch { /* non-fatal */ } finally {
      setNotifLoading(false);
    }
  }, [notifLoading]);

  const handleInstall = useCallback(async () => {
    if (!installPrompt) return;
    installPrompt.prompt();
    const { outcome } = await installPrompt.userChoice;
    if (outcome === "accepted") {
      setShowInstallBanner(false);
      setInstallPrompt(null);
    }
  }, [installPrompt]);

  // Fetch metrics
  const { data: metrics, isLoading: metricsLoading, isError: metricsError, refetch: refetchMetrics } = useQuery<DashboardMetrics>({
    queryKey: ["/api/dashboard/metrics"],
    queryFn: () => apiJson("/api/dashboard/metrics", "GET"),
    refetchInterval: 60000,
    retry: 1,
  });

  // Fetch critical alerts (last 10)
  const { data: alertsData = [], isLoading: alertsLoading, isError: alertsError, refetch: refetchAlerts } = useQuery<Alert[]>({
    queryKey: ["/api/siem/alerts", { severity: "critical", limit: 10 }],
    queryFn: () => apiJson("/api/siem/alerts?severity=critical&limit=10", "GET"),
    refetchInterval: 60_000,
    retry: 1,
  });

  // Optimistically hidden alert ids. Kept here (not in the row) so a rejected
  // acknowledge restores the row instead of silently swallowing the alert.
  const [acknowledgedIds, setAcknowledgedIds] = useState<Set<string>>(new Set());

  const acknowledgeMutation = useMutation({
    mutationFn: (alertId: string) =>
      apiJson(`/api/siem/alerts/${alertId}/acknowledge`, "POST"),
    onMutate: (alertId: string) => {
      setAcknowledgedIds((prev) => new Set(prev).add(alertId));
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/siem/alerts"] });
    },
    onError: (error: any, alertId: string) => {
      setAcknowledgedIds((prev) => {
        const next = new Set(prev);
        next.delete(alertId);
        return next;
      });
      toast({ title: "Error", description: error?.message || "Failed to acknowledge alert", variant: "destructive" });
    },
  });

  const handleRefresh = useCallback(() => {
    refetchMetrics();
    refetchAlerts();
  }, [refetchMetrics, refetchAlerts]);

  // Tab navigation routing
  const handleTabChange = useCallback((tab: NavTab) => {
    setActiveTab(tab);
    if (tab === "alerts") navigate("/siem-alerts");
    else if (tab === "offenses") navigate("/offenses");
    else if (tab === "soar") navigate("/soar-playbooks");
    else if (tab === "more") navigate("/dashboard");
    else setActiveTab("dashboard");
  }, [navigate]);

  // No invented numbers when the fetch failed: the old fallback object claimed
  // criticalAlerts: 0 and systemHealth: 100, so a dead metrics endpoint showed
  // the on-call a clean, perfectly healthy system on their phone. Each card now
  // renders an em dash until real data exists.
  const m = metrics ?? { criticalAlerts: null, activeOffenses: null, threatScore: null, systemHealth: null };
  const statValue = (v: number | null) => (metricsLoading || metricsError || v === null ? "—" : v);

  return (
    <RoleGuard minimum="analyst" fallback="page">
      <div
        style={{
          background: "#0f172a",
          minHeight: "100dvh",
          color: "#f1f5f9",
          fontFamily: '-apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif',
          maxWidth: 430,
          margin: "0 auto",
          // The fixed bottom nav plus the home indicator it sits above.
          paddingBottom: "calc(68px + env(safe-area-inset-bottom))",
        }}
      >
        {/* Header */}
        <header
          style={{
            background: "#0f172a",
            borderBottom: "1px solid #1e293b",
            padding: "12px 16px",
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            position: "sticky",
            top: 0,
            zIndex: 50,
            paddingTop: "calc(12px + env(safe-area-inset-top))",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <ShieldAlert size={24} color="#dc2626" />
            <span style={{ fontSize: 18, fontWeight: 700, color: "#f1f5f9" }}>ExSIEM</span>
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
            {/* Live indicator */}
            <div style={{ display: "flex", alignItems: "center", gap: 5 }}>
              <div
                style={{
                  width: 8,
                  height: 8,
                  borderRadius: "50%",
                  background: isConnected ? "#22c55e" : "#dc2626",
                  boxShadow: isConnected ? "0 0 6px #22c55e" : "0 0 6px #dc2626",
                  animation: isConnected ? "pulse 2s infinite" : "none",
                }}
              />
              <span style={{ fontSize: 11, color: isConnected ? "#22c55e" : "#dc2626" }}>
                {isConnected ? "LIVE" : "OFFLINE"}
              </span>
            </div>
            <button
              onClick={handleRefresh}
              aria-label="Refresh"
              style={{
                background: "transparent",
                border: "none",
                color: "#64748b",
                cursor: "pointer",
                padding: 4,
                minHeight: 44,
                minWidth: 44,
                display: "flex",
                alignItems: "center",
                justifyContent: "center",
                touchAction: "manipulation",
              }}
            >
              <RefreshCw size={18} />
            </button>
          </div>
        </header>

        <style>{`
          @keyframes pulse {
            0%, 100% { opacity: 1; }
            50% { opacity: 0.4; }
          }
        `}</style>

        {/* Install banner */}
        {showInstallBanner && (
          <div style={{
            background: "#1e293b",
            borderBottom: "1px solid #dc262633",
            padding: "10px 16px",
            display: "flex",
            alignItems: "center",
            gap: 10,
          }}>
            <Download size={18} color="#dc2626" />
            <span style={{ flex: 1, fontSize: 13, color: "#f1f5f9" }}>
              Add ExSIEM to your home screen
            </span>
            <button
              onClick={handleInstall}
              style={{
                background: "#dc2626",
                border: "none",
                borderRadius: 8,
                color: "#fff",
                padding: "6px 14px",
                fontSize: 12,
                fontWeight: 600,
                cursor: "pointer",
                touchAction: "manipulation",
              }}
            >
              Install
            </button>
            <button
              onClick={() => setShowInstallBanner(false)}
              aria-label="Dismiss install banner"
              style={{
                background: "transparent",
                border: "none",
                color: "#64748b",
                cursor: "pointer",
                padding: 4,
                touchAction: "manipulation",
              }}
            >
              <X size={16} />
            </button>
          </div>
        )}

        {/* iOS: no beforeinstallprompt, and push only inside the installed app. */}
        {iosNeedsInstall && (
          <div style={{
            background: "#1e293b",
            borderBottom: "1px solid #dc262633",
            padding: "10px 16px",
            display: "flex",
            alignItems: "center",
            gap: 10,
          }} data-testid="ios-install-hint">
            <Share2 size={18} color="#dc2626" style={{ flexShrink: 0 }} />
            <span style={{ flex: 1, fontSize: 13, color: "#f1f5f9", lineHeight: 1.4 }}>
              On iPhone and iPad, offense alerts need the installed app: tap Share, then <strong>Add to Home Screen</strong>, and open ExSIEM from there.
            </span>
            <button
              onClick={() => navigate("/mobile-app")}
              style={{ background: "transparent", border: "1px solid rgba(220,38,38,0.35)", borderRadius: 8, color: "#fca5a5", padding: "6px 10px", fontSize: 12, fontWeight: 600, cursor: "pointer", whiteSpace: "nowrap", touchAction: "manipulation" }}
            >
              How
            </button>
          </div>
        )}

        <main style={{ padding: "12px 16px", display: "flex", flexDirection: "column", gap: 16 }}>
          {(metricsError || alertsError) && (
            <div className="p-6">
              <div className="bg-red-900/20 border border-red-500/30 rounded-lg p-4 text-red-400">
                Failed to load dashboard data. Please refresh the page.
              </div>
            </div>
          )}
          {/* Stats row */}
          <section>
            <div style={{ display: "flex", gap: 8 }}>
              <StatCard
                label="Critical Alerts"
                value={statValue(m.criticalAlerts)}
                color="#dc2626"
                icon={ShieldAlert}
              />
              <StatCard
                label="Active Offenses"
                value={statValue(m.activeOffenses)}
                color="#ea580c"
                icon={AlertTriangle}
              />
              <StatCard
                label="Threat Score"
                value={statValue(m.threatScore)}
                color="#a855f7"
                icon={Swords}
              />
              <StatCard
                label="Health %"
                value={statValue(m.systemHealth)}
                color="#22c55e"
                icon={Heart}
              />
            </div>
          </section>

          {/* Quick actions */}
          <section>
            <h2 style={{ fontSize: 13, fontWeight: 600, color: "#94a3b8", marginBottom: 8, textTransform: "uppercase", letterSpacing: "0.05em" }}>
              Quick Actions
            </h2>
            <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
              {/* lib/quickActions.ts: Acknowledge Alert opens the queue on alerts
                  still waiting for one, Create Offense opens the create dialog. */}
              {quickActions.map((a) => {
                const { icon, color } = MOBILE_QUICK_ACTION_STYLE[a.id] ?? { icon: ChevronRight, color: "#94a3b8" };
                return (
                  <QuickActionButton key={a.id} label={a.label} icon={icon} color={color} onClick={() => navigate(a.href)} />
                );
              })}
            </div>
          </section>

          {/* Push notification opt-in. Rendered in every state: "unsupported"
              used to hide the section outright, which reads as "this build has
              no alerts" rather than "this browser/context cannot deliver them"
              — and over plain HTTP that is a deployment problem the operator
              can fix, not a missing feature (B54-UX-006). */}
          {(
            <section>
              {notifState === "granted" ? (
                <div style={{
                  background: "rgba(34,197,94,0.08)",
                  border: "1px solid rgba(34,197,94,0.25)",
                  borderRadius: 12,
                  padding: "10px 14px",
                  display: "flex",
                  alignItems: "center",
                  gap: 10,
                }}>
                  <BellRing size={18} color="#22c55e" />
                  <span style={{ flex: 1, fontSize: 13, color: "#86efac" }}>
                    Offense alerts enabled
                  </span>
                  <button
                    onClick={handleDisableNotifications}
                    disabled={notifLoading}
                    style={{
                      background: "transparent",
                      border: "1px solid rgba(34,197,94,0.3)",
                      borderRadius: 8,
                      color: "#86efac",
                      padding: "5px 12px",
                      fontSize: 11,
                      fontWeight: 600,
                      cursor: "pointer",
                      touchAction: "manipulation",
                      opacity: notifLoading ? 0.5 : 1,
                    }}
                  >
                    Disable
                  </button>
                </div>
              ) : notifState === "insecure" || notifState === "unsupported" ? (
                <div style={{
                  background: "rgba(245,158,11,0.08)",
                  border: "1px solid rgba(245,158,11,0.3)",
                  borderRadius: 12,
                  padding: "10px 14px",
                  display: "flex",
                  alignItems: "flex-start",
                  gap: 10,
                }} data-testid="push-unavailable">
                  <BellOff size={18} color="#f59e0b" style={{ flexShrink: 0, marginTop: 2 }} />
                  <span style={{ fontSize: 13, color: "#fcd34d", lineHeight: 1.4 }}>
                    {notifState === "insecure"
                      ? "Offense alerts need a secure connection. This page was opened over plain HTTP, so your browser withholds the service worker and push notifications. Reopen ExSIEM over HTTPS to enable them."
                      : "This browser does not support push notifications. On iOS, add ExSIEM to your home screen from Safari and open it from there."}
                  </span>
                </div>
              ) : notifState === "stale" ? (
                <div style={{
                  background: "rgba(245,158,11,0.08)",
                  border: "1px solid rgba(245,158,11,0.3)",
                  borderRadius: 12,
                  padding: "10px 14px",
                  display: "flex",
                  alignItems: "center",
                  gap: 10,
                }} data-testid="push-stale">
                  <BellOff size={18} color="#f59e0b" style={{ flexShrink: 0 }} />
                  <div style={{ flex: 1, minWidth: 0 }}>
                    <div style={{ fontSize: 13, fontWeight: 600, color: "#fcd34d" }}>
                      Offense alerts stopped reaching this device
                    </div>
                    <div style={{ fontSize: 11, color: "#fcd34d", marginTop: 2, lineHeight: 1.4 }}>
                      {staleReason}
                    </div>
                  </div>
                  <button
                    onClick={() => { void handleReenableNotifications(); }}
                    disabled={notifLoading}
                    style={{
                      background: "rgba(220,38,38,0.12)",
                      border: "1px solid rgba(220,38,38,0.35)",
                      borderRadius: 8,
                      color: "#f1f5f9",
                      padding: "6px 12px",
                      fontSize: 11,
                      fontWeight: 600,
                      cursor: notifLoading ? "default" : "pointer",
                      whiteSpace: "nowrap",
                      touchAction: "manipulation",
                      opacity: notifLoading ? 0.5 : 1,
                    }}
                  >
                    {notifLoading ? "Working…" : "Re-enable"}
                  </button>
                </div>
              ) : notifState === "denied" ? (
                <div style={{
                  background: "rgba(220,38,38,0.08)",
                  border: "1px solid rgba(220,38,38,0.25)",
                  borderRadius: 12,
                  padding: "10px 14px",
                  display: "flex",
                  alignItems: "center",
                  gap: 10,
                }}>
                  <BellOff size={18} color="#dc2626" />
                  <span style={{ fontSize: 13, color: "#fca5a5", lineHeight: 1.4 }}>
                    Notifications blocked. Enable them in your browser/phone settings.
                  </span>
                </div>
              ) : (
                <button
                  onClick={handleEnableNotifications}
                  disabled={notifLoading}
                  style={{
                    width: "100%",
                    background: notifLoading ? "#1e293b" : "rgba(220,38,38,0.12)",
                    border: "1px solid rgba(220,38,38,0.35)",
                    borderRadius: 12,
                    padding: "12px 14px",
                    display: "flex",
                    alignItems: "center",
                    gap: 10,
                    cursor: notifLoading ? "default" : "pointer",
                    touchAction: "manipulation",
                    opacity: notifLoading ? 0.6 : 1,
                  }}
                >
                  <Bell size={18} color="#dc2626" />
                  <div style={{ flex: 1, textAlign: "left" }}>
                    <div style={{ fontSize: 13, fontWeight: 600, color: "#f1f5f9" }}>
                      {notifLoading ? "Requesting…" : "Enable Offense Alerts"}
                    </div>
                    <div style={{ fontSize: 11, color: "#64748b", marginTop: 2 }}>
                      Get push notifications for critical & high offenses
                    </div>
                  </div>
                  <ChevronRight size={14} color="#64748b" />
                </button>
              )}
            </section>
          )}

          {/* Recent critical alerts */}
          <section>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 8 }}>
              <h2 style={{ fontSize: 13, fontWeight: 600, color: "#94a3b8", textTransform: "uppercase", letterSpacing: "0.05em" }}>
                Critical Alerts
              </h2>
              <button
                onClick={() => navigate("/siem-alerts")}
                style={{
                  background: "transparent",
                  border: "none",
                  color: "#dc2626",
                  fontSize: 12,
                  cursor: "pointer",
                  display: "flex",
                  alignItems: "center",
                  gap: 2,
                  minHeight: 44,
                  padding: "0 4px",
                  touchAction: "manipulation",
                }}
              >
                View All <ChevronRight size={14} />
              </button>
            </div>

            {alertsError ? (
              <div style={{ color: "#f87171", fontSize: 13, textAlign: "center", padding: 24, background: "rgba(220,38,38,0.1)", borderRadius: 10, border: "1px solid rgba(220,38,38,0.3)" }}>
                Failed to load alerts. Please refresh.
              </div>
            ) : alertsLoading ? (
              <div style={{ color: "#64748b", fontSize: 13, textAlign: "center", padding: 24 }}>
                Loading alerts...
              </div>
            ) : alertsData.length === 0 ? (
              <div
                style={{
                  background: "#1e293b",
                  borderRadius: 12,
                  padding: 24,
                  textAlign: "center",
                  color: "#64748b",
                  fontSize: 13,
                }}
              >
                <CheckCircle size={32} color="#22c55e" style={{ margin: "0 auto 8px" }} />
                No critical alerts
              </div>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                {alertsData.slice(0, 10).map((alert) => (
                  <AlertRow
                    key={alert.id}
                    alert={alert}
                    acknowledged={acknowledgedIds.has(alert.id)}
                    onAcknowledge={(id) => acknowledgeMutation.mutate(id)}
                  />
                ))}
              </div>
            )}
          </section>

          {/* Connection status banner when offline */}
          {!isConnected && (
            <div
              style={{
                background: "rgba(220,38,38,0.1)",
                border: "1px solid rgba(220,38,38,0.3)",
                borderRadius: 10,
                padding: "10px 14px",
                display: "flex",
                alignItems: "center",
                gap: 8,
                fontSize: 12,
                color: "#fca5a5",
              }}
            >
              <WifiOff size={16} color="#dc2626" />
              Live updates paused — working offline
            </div>
          )}
        </main>

        <BottomNav active={activeTab} onChange={handleTabChange} />
      </div>
    </RoleGuard>
  );
}
