import { useState } from "react";
import { useLocation } from "wouter";
import { useQueryClient, useQuery } from "@tanstack/react-query";
import { ArrowLeft, RefreshCw, Search, User } from "lucide-react";
import { Button } from "@/components/ui/button";
import { useAuth } from "@/hooks/useAuth";
import { cn } from "@/lib/utils";

interface SIEMNavigationProps {
  title: string;
  icon?: React.ComponentType<{ className?: string }>;
  children?: React.ReactNode;
  backTo?: string;
  showBack?: boolean;
  showRefresh?: boolean;
}

interface SystemStatus {
  threatScore: number;
  systemStatus: string;
  recentAlerts: number;
}

export default function SIEMNavigation({
  title,
  icon: Icon,
  children,
  backTo = "/",
  showBack = true,
  showRefresh = true,
}: SIEMNavigationProps) {
  const [, navigate] = useLocation();
  const queryClient = useQueryClient();
  const { user } = useAuth();
  const [isRefreshing, setIsRefreshing] = useState(false);

  const { data: systemStatus } = useQuery<SystemStatus>({
    queryKey: ["/api/system-status"],
    refetchInterval: 30_000,
    staleTime: 30_000,
    retry: false,
  });

  const handleBack = () => {
    if (window.history.length > 1) {
      window.history.back();
    } else {
      navigate(backTo);
    }
  };

  const handleRefresh = () => {
    setIsRefreshing(true);
    queryClient.invalidateQueries();
    setTimeout(() => setIsRefreshing(false), 800);
  };

  const handleSearch = () => {
    window.location.href = "/exql";
  };

  // threatScore from API is 0–10 scale; treat as 0–100 by multiplying by 10
  const rawScore = systemStatus?.threatScore ?? 0;
  const scaledScore = rawScore * 10;

  type ThreatLevel = { dot: string; label: string };
  const threatLevel: ThreatLevel =
    scaledScore > 70
      ? { dot: "bg-red-500", label: "HIGH RISK" }
      : scaledScore > 40
      ? { dot: "bg-amber-500", label: "ELEVATED" }
      : { dot: "bg-green-500", label: "NOMINAL" };

  // Derive initials from user object
  const initials: string | null = (() => {
    const u = user as
      | { firstName?: string; lastName?: string; email?: string }
      | undefined;
    if (!u) return null;
    if (u.firstName && u.lastName) {
      return `${u.firstName[0]}${u.lastName[0]}`.toUpperCase();
    }
    if (u.firstName) return u.firstName[0].toUpperCase();
    if (u.email) return u.email[0].toUpperCase();
    return null;
  })();

  return (
    <header
      className={cn(
        "relative flex h-12 items-center px-3",
        "bg-[#070b14]",
        "border-b border-white/[0.07]",
      )}
    >
      {/* ── Left section ── */}
      <div className="flex items-center gap-2 min-w-0">
        {showBack && (
          <Button
            variant="ghost"
            size="icon-sm"
            onClick={handleBack}
            aria-label="Go back"
            className="text-slate-400 hover:text-white shrink-0"
          >
            <ArrowLeft className="h-4 w-4" />
          </Button>
        )}

        {/* Logo */}
        <div className="flex items-baseline gap-1 shrink-0">
          <span className="text-sm font-bold text-sky-400 tracking-wide">
            EXSIEM
          </span>
          <span className="text-[10px] font-mono text-slate-500">v0.8</span>
        </div>

        {/* Separator */}
        <span className="text-white/10 select-none shrink-0">|</span>

        {/* Page icon + title */}
        <div className="flex items-center gap-1.5 min-w-0">
          {Icon && <Icon className="h-4 w-4 text-sky-400 shrink-0" />}
          <span className="text-sm font-semibold text-slate-200 tracking-wide truncate">
            {title}
          </span>
        </div>
      </div>

      {/* ── Center section (absolute) ── */}
      <div className="absolute left-1/2 -translate-x-1/2">
        <div
          role="button"
          tabIndex={0}
          onClick={handleSearch}
          onKeyDown={(e) => e.key === "Enter" && handleSearch()}
          className={cn(
            "w-64 flex items-center gap-2 px-3 h-7 rounded",
            "border border-white/10 bg-white/[0.04]",
            "text-slate-500 text-xs cursor-pointer",
            "hover:border-white/20 hover:bg-white/[0.07]",
            "transition-colors select-none",
          )}
        >
          <Search className="h-3 w-3 shrink-0" />
          <span>Search offenses, alerts, IPs...</span>
        </div>
      </div>

      {/* ── Right section ── */}
      <div className="ml-auto flex items-center gap-2">
        {showRefresh && (
          <Button
            variant="ghost"
            size="icon-sm"
            onClick={handleRefresh}
            aria-label="Refresh data"
            className="text-slate-400 hover:text-white"
          >
            <RefreshCw
              className={cn("h-3.5 w-3.5", isRefreshing && "animate-spin")}
            />
          </Button>
        )}

        {/* Threat level indicator */}
        <div className="flex items-center gap-1.5">
          <span
            className={cn(
              "h-1.5 w-1.5 rounded-full shrink-0",
              threatLevel.dot,
            )}
          />
          <span
            className={cn(
              "text-[10px] font-semibold uppercase tracking-wider",
              scaledScore > 70
                ? "text-red-400"
                : scaledScore > 40
                ? "text-amber-400"
                : "text-green-400",
            )}
          >
            {threatLevel.label}
          </span>
        </div>

        {/* Separator before children */}
        {children && (
          <span className="text-white/10 select-none">|</span>
        )}

        {/* Page-specific controls */}
        {children && (
          <div className="flex items-center gap-2">{children}</div>
        )}

        {/* Separator before avatar */}
        <span className="text-white/10 select-none">|</span>

        {/* User avatar */}
        <div
          className={cn(
            "h-7 w-7 rounded-full shrink-0",
            "bg-sky-500/20 border border-sky-500/30",
            "text-sky-400 text-[10px] font-bold",
            "flex items-center justify-center cursor-pointer",
          )}
          title={
            (user as { email?: string } | undefined)?.email ?? "User profile"
          }
        >
          {initials ? (
            initials
          ) : (
            <User className="h-3.5 w-3.5" />
          )}
        </div>
      </div>
    </header>
  );
}
