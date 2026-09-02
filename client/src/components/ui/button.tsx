import * as React from "react"
import { Slot } from "@radix-ui/react-slot"
import { cva, type VariantProps } from "class-variance-authority"
import { cn } from "@/lib/utils"

const buttonVariants = cva(
  "inline-flex items-center justify-center gap-1.5 whitespace-nowrap rounded text-sm font-medium transition-all duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-1 disabled:pointer-events-none disabled:opacity-40 [&_svg]:pointer-events-none [&_svg]:size-3.5 [&_svg]:shrink-0",
  {
    variants: {
      variant: {
        default:
          "bg-primary text-primary-foreground shadow-sm hover:bg-primary/85 active:scale-[0.97]",
        destructive:
          "bg-destructive/15 text-destructive border border-destructive/30 hover:bg-destructive hover:text-destructive-foreground active:scale-[0.97]",
        outline:
          "border border-border bg-transparent text-foreground hover:bg-muted/60 active:scale-[0.97]",
        secondary:
          "bg-secondary text-secondary-foreground hover:bg-secondary/70 active:scale-[0.97]",
        ghost:
          "text-muted-foreground hover:bg-muted/60 hover:text-foreground",
        link:
          "text-primary underline-offset-4 hover:underline p-0 h-auto",
        /* New variants for SIEM context */
        danger:
          "bg-destructive text-destructive-foreground shadow-sm hover:bg-destructive/85 active:scale-[0.97]",
        success:
          "bg-success text-success-foreground shadow-sm hover:bg-success/85 active:scale-[0.97]",
        subtle:
          "bg-muted/50 text-muted-foreground border border-border/50 hover:bg-muted hover:text-foreground active:scale-[0.97]",
      },
      size: {
        default: "h-8 px-3.5 py-1.5",
        sm: "h-7 px-2.5 text-xs",
        lg: "h-10 px-5 text-sm",
        xl: "h-11 px-6 text-base",
        icon: "h-8 w-8",
        "icon-sm": "h-6 w-6 [&_svg]:size-3",
        "icon-lg": "h-10 w-10 [&_svg]:size-5",
      },
    },
    defaultVariants: {
      variant: "default",
      size: "default",
    },
  }
)

export interface ButtonProps
  extends React.ButtonHTMLAttributes<HTMLButtonElement>,
    VariantProps<typeof buttonVariants> {
  asChild?: boolean
}

const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(
  ({ className, variant, size, asChild = false, ...props }, ref) => {
    const Comp = asChild ? Slot : "button"
    return (
      <Comp
        className={cn(buttonVariants({ variant, size, className }))}
        ref={ref}
        {...props}
      />
    )
  }
)
Button.displayName = "Button"

export { Button, buttonVariants }
