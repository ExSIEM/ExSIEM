import { useLocation } from "wouter";
import { ArrowLeft } from "lucide-react";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";

interface SIEMNavigationProps {
  title: string;
  icon?: React.ComponentType<{ className?: string }>;
  children?: React.ReactNode;
  backTo?: string;
  showBack?: boolean;
  showRefresh?: boolean;  // kept for API compat, handled by AppShell now
}

export default function SIEMNavigation({
  title,
  icon: Icon,
  children,
  backTo = "/",
  showBack = true,
}: SIEMNavigationProps) {
  const [, navigate] = useLocation();

  const handleBack = () => {
    if (window.history.length > 1) {
      window.history.back();
    } else {
      navigate(backTo);
    }
  };

  return (
    <div className={cn(
      "flex items-center gap-2.5 px-4 h-11 shrink-0",
      "bg-white dark:bg-[#0a1020] border-b border-gray-200 dark:border-white/[0.07]",
    )}>
      {showBack && (
        <Button
          variant="ghost"
          size="icon-sm"
          onClick={handleBack}
          aria-label="Go back"
          className="text-gray-500 dark:text-slate-500 hover:text-gray-900 dark:hover:text-slate-200 shrink-0 -ml-1"
        >
          <ArrowLeft className="h-4 w-4" />
        </Button>
      )}

      {Icon && <Icon className="h-4 w-4 text-sky-500 dark:text-sky-400 shrink-0" />}

      <h2 className="text-sm font-semibold text-gray-800 dark:text-slate-200 tracking-wide truncate flex-1">
        {title}
      </h2>

      {children && (
        <div className="flex items-center gap-2 shrink-0">{children}</div>
      )}
    </div>
  );
}
