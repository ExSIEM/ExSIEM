import * as React from "react"
import { cva, type VariantProps } from "class-variance-authority"
import { cn } from "@/lib/utils"

const badgeVariants = cva(
  "inline-flex items-center gap-1 rounded border px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide transition-colors select-none",
  {
    variants: {
      variant: {
        default:
          "border-transparent bg-primary/15 text-primary",
        secondary:
          "border-transparent bg-secondary text-secondary-foreground",
        destructive:
          "border-transparent bg-destructive/15 text-destructive",
        outline:
          "border-border text-muted-foreground",
        /* Severity variants */
        critical:
          "border-transparent bg-[hsl(var(--sev-critical)/0.15)] text-[hsl(var(--sev-critical))]",
        high:
          "border-transparent bg-[hsl(var(--sev-high)/0.15)] text-[hsl(var(--sev-high))]",
        medium:
          "border-transparent bg-[hsl(var(--sev-medium)/0.15)] text-[hsl(var(--sev-medium))]",
        low:
          "border-transparent bg-[hsl(var(--sev-low)/0.12)] text-[hsl(var(--sev-low))]",
        info:
          "border-transparent bg-[hsl(var(--sev-info)/0.12)] text-[hsl(var(--sev-info))]",
        /* Status variants */
        success:
          "border-transparent bg-[hsl(145_70%_50%/0.15)] text-[hsl(145,70%,45%)] dark:text-[hsl(145,70%,55%)]",
        warning:
          "border-transparent bg-[hsl(43_96%_52%/0.15)] text-[hsl(43,96%,42%)] dark:text-[hsl(43,96%,58%)]",
        ghost:
          "border-transparent bg-muted/60 text-muted-foreground",
      },
    },
    defaultVariants: {
      variant: "default",
    },
  }
)

export interface BadgeProps
  extends React.HTMLAttributes<HTMLDivElement>,
    VariantProps<typeof badgeVariants> {}

function Badge({ className, variant, ...props }: BadgeProps) {
  return (
    <div className={cn(badgeVariants({ variant }), className)} {...props} />
  )
}

export { Badge, badgeVariants }
