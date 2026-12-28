import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import path from "path";
import { readFileSync } from "fs";
import { compression } from "vite-plugin-compression2";

// Single source of truth for the displayed app version — package.json. The UI
// header previously hardcoded "v2.0.0", which drifted far from the real version.
// NB: this module is also imported by server/index.ts (for setupVite) and thus
// bundled into dist/index.js. In the bundled production server import.meta.dirname
// is dist/ (which has no package.json), so this top-level read MUST NOT throw or
// it crashes the server at boot. The value is only consumed when Vite builds the
// client (from the project root, where the read succeeds); fall back otherwise.
let appVersion = "0.0.0";
try {
  appVersion = JSON.parse(
    readFileSync(path.resolve(import.meta.dirname, "package.json"), "utf-8"),
  ).version as string;
} catch {
  // no package.json next to the bundled server — client is already built, so a
  // placeholder here is harmless (the server never consumes __APP_VERSION__).
}

// The commit this build was made from (tools/write-build-info.cjs writes it just
// before Vite runs). Absent — a dev server, or this file evaluated inside the
// bundled server — the shell shows the version alone.
let appBuild = "";
try {
  const info = JSON.parse(readFileSync(path.resolve(import.meta.dirname, "dist", "build-info.json"), "utf-8"));
  if (typeof info?.short === "string" && /^[0-9a-f]{7}$/.test(info.short)) appBuild = info.short + (info.dirty ? "+" : "");
} catch {
  // no build record
}

export default defineConfig({
  define: {
    __APP_VERSION__: JSON.stringify(appVersion),
    __APP_BUILD__: JSON.stringify(appBuild),
  },
  plugins: [
    react(),
    compression({ algorithms: ["gzip"], exclude: [/\.(br)$/, /\.(gz)$/] }),
  ],
  resolve: {
    alias: {
      "@": path.resolve(import.meta.dirname, "client", "src"),
      "@shared": path.resolve(import.meta.dirname, "shared"),
      "@assets": path.resolve(import.meta.dirname, "attached_assets"),
    },
  },
  root: path.resolve(import.meta.dirname, "client"),
  build: {
    outDir: path.resolve(import.meta.dirname, "dist/public"),
    emptyOutDir: true,
    sourcemap: false,
    // Fonts are never inlined. Vite turns any asset under 4 KB into a `data:`
    // URI, and the smallest subsets of the two bundled typefaces are that
    // small — but the server's Content-Security-Policy allows fonts from 'self'
    // only, so the browser refused them and logged a policy violation on every
    // page. Emitting them as files keeps the policy as tight as it was.
    assetsInlineLimit: (file) => (/\.(?:woff2?|ttf|otf|eot)$/i.test(file) ? false : undefined),
    rollupOptions: {
      output: {
        manualChunks: {
          "vendor-react":   ["react", "react-dom"],
          "vendor-charts":  ["recharts"],
          "vendor-graph":   ["@xyflow/react"],
          "vendor-motion":  ["framer-motion"],
          "vendor-radix": [
            "@radix-ui/react-accordion", "@radix-ui/react-alert-dialog",
            "@radix-ui/react-avatar", "@radix-ui/react-checkbox",
            "@radix-ui/react-collapsible", "@radix-ui/react-context-menu",
            "@radix-ui/react-dialog", "@radix-ui/react-dropdown-menu",
            "@radix-ui/react-hover-card", "@radix-ui/react-label",
            "@radix-ui/react-menubar", "@radix-ui/react-navigation-menu",
            "@radix-ui/react-popover", "@radix-ui/react-progress",
            "@radix-ui/react-radio-group", "@radix-ui/react-scroll-area",
            "@radix-ui/react-select", "@radix-ui/react-separator",
            "@radix-ui/react-slider", "@radix-ui/react-switch",
            "@radix-ui/react-tabs", "@radix-ui/react-toast",
            "@radix-ui/react-toggle", "@radix-ui/react-tooltip",
          ],
          "vendor-tanstack": ["@tanstack/react-query", "wouter"],
          "vendor-icons":   ["lucide-react"],
          // Tiny helpers every screen uses. Left unassigned, Rollup put clsx in
          // vendor-charts (recharts depends on it), which made the entry chunk
          // import the charts chunk — and the whole charts library was preloaded
          // on the login page for the sake of one 300-byte function.
          "vendor-utils":   ["clsx", "tailwind-merge", "class-variance-authority"],
        },
      },
    },
  },
  server: {
    fs: {
      strict: true,
      deny: ["**/.*"],
    },
  },
});
