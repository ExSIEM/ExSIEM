/**
 * Mobile App entry point (nav item /mobile-app).
 *
 * Previously a placeholder that advertised an unavailable app and could not complete
 * its stated install workflow (2.550.0 audit FEAT-001). The full PWA
 * install experience already exists in mobile-install.tsx — standalone-mode detection,
 * a scan-to-install QR + link, iOS/Android add-to-home-screen instructions, and an
 * "already installed" state, backed by the real manifest.json + service worker. This
 * route now renders that real flow instead of a placeholder, so the "Mobile App"
 * navigation item leads to a working install path.
 *
 * #StumpIndustriesLLC;)
 */
import MobileInstall from "./mobile-install";

export default function MobileApp() {
  return <MobileInstall />;
}
