import { cn } from "@/lib/utils";

interface BrandLogoProps {
    variant?: "full" | "icon";
    size?: "sm" | "md" | "lg" | "xl";
    className?: string;
}

/**
 * ExSIEM Brand Logo Component
 * 
 * Security: Uses safe image sources from public directory.
 * No external URLs or user-provided content to prevent XSS.
 */
export default function BrandLogo({
    variant = "full",
    size = "md",
    className
}: BrandLogoProps) {
    // Define size mappings - using explicit values for security and consistency
    const sizeClasses = {
        sm: variant === "full" ? "h-8" : "h-6 w-6",
        md: variant === "full" ? "h-10" : "h-8 w-8",
        lg: variant === "full" ? "h-14" : "h-12 w-12",
        xl: variant === "full" ? "h-20" : "h-16 w-16",
    };

    // Determine image source - only using trusted local assets
    const imageSrc = variant === "full" ? "/exsiem-logo.png" : "/exsiem-icon.png";

    // Alt text for accessibility and SEO
    const altText = variant === "full"
        ? "ExSIEM - Security Information and Event Management Platform"
        : "ExSIEM Security Shield";

    return (
        <img
            src={imageSrc}
            alt={altText}
            className={cn(
                sizeClasses[size],
                "object-contain",
                className
            )}
            // Security: Prevent referrer leakage
            referrerPolicy="no-referrer"
            // Security: Don't allow the image to load external resources
            crossOrigin="anonymous"
        />
    );
}
