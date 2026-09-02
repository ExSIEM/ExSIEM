import { cn } from "@/lib/utils";
import type { ReactNode } from "react";

interface PageContainerProps {
  children: ReactNode;
  /** Remove the max-width cap for full-bleed workbenches (log search, consoles). */
  wide?: boolean;
  className?: string;
}

/**
 * The standard page body inside AppShell. Deliberately paints no background
 * and pins no viewport height: the shell's <main> already paints the canvas
 * and scrolls — 74 pages once re-declared their own full-page shell inside
 * it, each picking a different canvas color, which is where the app's visual
 * inconsistency came from. Migrated pages delete that root and wrap their
 * content in this.
 */
export function PageContainer({ children, wide = false, className }: PageContainerProps) {
  return (
    <div className={cn("mx-auto w-full max-w-7xl space-y-6 px-4 py-6 md:px-6", wide && "max-w-none", className)}>
      {children}
    </div>
  );
}
