import { createRoot } from "react-dom/client";
import { ThemeProvider } from "@/contexts/ThemeContext";
import { ErrorBoundary } from "@/components/ErrorBoundary";
import App from "./App";
// Self-hosted variable fonts (bundled woff2 — no CDN, offline-safe). index.css
// has always REQUESTED Inter/JetBrains Mono; until these imports nothing
// actually shipped them, so the whole app fell back to system-ui. Imported
// before index.css so @font-face lands ahead of the rules that use it.
import "@fontsource-variable/inter";
import "@fontsource-variable/jetbrains-mono";
import "./index.css";

// Outermost boundary. App.tsx has one INSIDE AppShell, which catches a page
// that throws — but a throw in AppShell itself (branding, the tenant switcher,
// navigation) or in the pre-auth router branches happened above it and
// unmounted the whole tree to a blank page. This one has no resetKey: if the
// shell cannot render, the fallback's reload is the only way forward.
createRoot(document.getElementById("root")!).render(
  <ErrorBoundary>
    <ThemeProvider>
      <App />
    </ThemeProvider>
  </ErrorBoundary>
);

// The service worker is registered ONCE, by /register-sw.js (loaded from
// index.html — see security-regression gate 543). A second registration here,
// keyed on the app version instead of the bundle hash, registered a DIFFERENT
// script URL for the same scope on every page load: each worker's `activate`
// purged the other's cache, so the /assets cache-first layer never survived a
// reload and every navigation paid two SW installs and two extra shell fetches.
