import { Card, CardContent } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { QrCode, Smartphone } from "lucide-react";

/**
 * Mobile App entry point — placeholder while the mobile experience is built out.
 * The full PWA install flow lives in mobile-install.tsx and will be wired up here
 * later; for now this just advertises that the app is on the way.
 */
export default function MobileApp() {
  return (
    <div className="flex flex-1 items-center justify-center p-6">
      <Card className="w-full max-w-md">
        <CardContent className="flex flex-col items-center gap-5 px-8 py-10 text-center">
          <div className="relative">
            <div className="flex h-44 w-44 items-center justify-center rounded-xl border border-border bg-muted/40">
              <QrCode className="h-28 w-28 text-muted-foreground/40" strokeWidth={1.25} />
            </div>
            <div className="absolute inset-0 flex items-center justify-center rounded-xl bg-background/40 backdrop-blur-[2px]">
              <Badge variant="secondary" className="text-xs font-semibold tracking-wide">
                Coming Soon
              </Badge>
            </div>
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center justify-center gap-2">
              <Smartphone className="h-5 w-5 text-primary" />
              <h1 className="text-xl font-semibold text-foreground">Mobile App</h1>
            </div>
            <p className="text-sm text-muted-foreground">
              Mobile app coming soon.
            </p>
          </div>

          <p className="max-w-xs text-xs leading-relaxed text-muted-foreground/80">
            Scan-to-install for iOS and Android is on the way. You'll be able to point
            your phone camera at a QR code here to add ExSIEM to your home screen.
          </p>
        </CardContent>
      </Card>
    </div>
  );
}
