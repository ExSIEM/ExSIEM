import { cn } from "@/lib/utils";
import BrandLogo from "./BrandLogo";
import { BRAND_HASHTAG, BRAND_PRODUCT, BRAND_VENDOR, brandCopyright } from "@shared/brand";

interface BrandFooterProps {
    className?: string;
    showLogo?: boolean;
}

/**
 * ExSIEM Brand Footer Component
 * 
 * Security: All content is statically defined, no user input rendering.
 * Links use proper security attributes.
 */
export default function BrandFooter({
    className,
    showLogo = true
}: BrandFooterProps) {
    const currentYear = new Date().getFullYear();

    return (
        <footer
            className={cn(
                "border-t bg-white dark:bg-gray-950",
                className
            )}
        >
            <div className="container mx-auto px-4 py-6">
                <div className="flex flex-col md:flex-row items-center justify-between gap-4">
                    {/* Logo Section */}
                    {showLogo && (
                        <div className="flex items-center space-x-3">
                            <BrandLogo variant="icon" size="sm" />
                            <div className="text-sm">
                                <p className="font-semibold text-gray-900 dark:text-white">
                                    {BRAND_PRODUCT}
                                </p>
                                <p className="text-xs text-gray-600 dark:text-gray-400">
                                    Enterprise Security Platform
                                </p>
                            </div>
                        </div>
                    )}

                    {/* Copyright and Branding */}
                    <div className="text-center md:text-right">
                        <p className="text-sm text-gray-600 dark:text-gray-300">
                            {brandCopyright(currentYear)}. All rights reserved.
                        </p>
                        <p className="text-xs text-gray-500 dark:text-gray-400 mt-1">
                            Advanced cybersecurity threat detection platform
                        </p>
                    </div>
                </div>

                {/* Security Notice - Optional */}
                <div className="mt-4 pt-4 border-t border-gray-200 dark:border-gray-800">
                    <p className="text-xs text-center text-gray-500 dark:text-gray-400">
                        🔒 Secured by {BRAND_PRODUCT} | Built for MSSPs and Security Operations Centers
                        <br />
                        <span className="opacity-80">A {BRAND_VENDOR} product · Free and open source under the AGPLv3</span>
                        <br />
                        <span className="opacity-60">{BRAND_HASHTAG}</span>
                    </p>
                </div>
            </div>
        </footer>
    );
}
