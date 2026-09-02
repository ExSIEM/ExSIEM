import type { Config } from "tailwindcss";

const SHADES = [50, 100, 200, 300, 400, 500, 600, 700, 800, 900, 950] as const;

// Accent scale — reads the `--accent-*` CSS vars (the brand source of truth in
// client/src/index.css). Shared by the `brand`, `cyan`, and `sky` color scales so
// one edit to those vars recolors the whole app. <alpha-value> keeps Tailwind
// opacity modifiers working (e.g. bg-brand-500/20).
const accentScale = Object.fromEntries(
  SHADES.map((n) => [n, `hsl(var(--accent-${n}) / <alpha-value>)`]),
) as Record<number, string>;

// Full palette as CSS vars: every `<family>-<shade>` reads `--<family>-<shade>`
// (space-separated R G B channels defined in client/src/index.css :root). This
// makes ALL hardcoded color utilities across the app (gray/red/green/blue/…)
// controllable from that one file — edit a var, recolor everywhere. Seeded to
// Tailwind's defaults, so it's a no-op until you change a value.
const varScale = (family: string) =>
  Object.fromEntries(
    SHADES.map((n) => [n, `rgb(var(--${family}-${n}) / <alpha-value>)`]),
  ) as Record<number, string>;

const PALETTE_FAMILIES = [
  "slate", "gray", "zinc", "neutral", "stone", "red", "orange", "amber",
  "yellow", "lime", "green", "emerald", "teal", "blue", "indigo", "violet",
  "purple", "fuchsia", "pink", "rose",
] as const;
const paletteScales = Object.fromEntries(
  PALETTE_FAMILIES.map((f) => [f, varScale(f)]),
) as Record<string, Record<number, string>>;

export default {
  darkMode: ["class"],
  content: ["./client/index.html", "./client/src/**/*.{js,jsx,ts,tsx}"],
  theme: {
    extend: {
      // The variable fonts are shipped by @fontsource-variable imports in
      // client/src/main.tsx — these stacks lead with them and fall back to the
      // same system chain index.css always declared.
      fontFamily: {
        sans: ['"Inter Variable"', "Inter", '"SF Pro Display"', "system-ui", "-apple-system", "sans-serif"],
        mono: ['"JetBrains Mono Variable"', '"JetBrains Mono"', '"Fira Code"', '"Cascadia Code"', "Consolas", "monospace"],
      },
      borderRadius: {
        lg: "var(--radius)",
        md: "calc(var(--radius) - 2px)",
        sm: "calc(var(--radius) - 4px)",
      },
      colors: {
        // Brand accent — SINGLE SOURCE OF TRUTH.
        // All three of these read the `--accent-*` scale defined in
        // client/src/index.css (:root). Adjust those 11 CSS vars to recolor the
        // entire app's accent at once:
        //   • `brand-*`  — the semantic name to use in NEW components.
        //   • `cyan-*` / `sky-*` — remapped so the ~420 EXISTING hardcoded usages
        //     across pages (headers, icons, badges, gradients, app shell) follow
        //     the same knob instead of literal electric-cyan values.
        // <alpha-value> keeps opacity modifiers (e.g. bg-cyan-500/20) working.
        brand: accentScale,
        cyan: accentScale,
        sky: accentScale,
        // Every other Tailwind color family → CSS vars (single-source-of-truth
        // palette; see client/src/index.css :root). Spread first so the semantic
        // theme tokens below always win over any same-named key.
        ...paletteScales,
        background: "hsl(var(--background) / <alpha-value>)",
        foreground: "hsl(var(--foreground) / <alpha-value>)",
        card: {
          DEFAULT: "hsl(var(--card) / <alpha-value>)",
          foreground: "hsl(var(--card-foreground) / <alpha-value>)",
        },
        popover: {
          DEFAULT: "hsl(var(--popover) / <alpha-value>)",
          foreground: "hsl(var(--popover-foreground) / <alpha-value>)",
        },
        primary: {
          DEFAULT: "hsl(var(--primary) / <alpha-value>)",
          foreground: "hsl(var(--primary-foreground) / <alpha-value>)",
        },
        secondary: {
          DEFAULT: "hsl(var(--secondary) / <alpha-value>)",
          foreground: "hsl(var(--secondary-foreground) / <alpha-value>)",
        },
        muted: {
          DEFAULT: "hsl(var(--muted) / <alpha-value>)",
          foreground: "hsl(var(--muted-foreground) / <alpha-value>)",
        },
        accent: {
          DEFAULT: "hsl(var(--accent) / <alpha-value>)",
          foreground: "hsl(var(--accent-foreground) / <alpha-value>)",
        },
        destructive: {
          DEFAULT: "hsl(var(--destructive) / <alpha-value>)",
          foreground: "hsl(var(--destructive-foreground) / <alpha-value>)",
        },
        success: {
          DEFAULT: "hsl(var(--success) / <alpha-value>)",
          foreground: "hsl(var(--success-foreground) / <alpha-value>)",
        },
        border: "hsl(var(--border) / <alpha-value>)",
        input: "hsl(var(--input) / <alpha-value>)",
        ring: "hsl(var(--ring) / <alpha-value>)",
        chart: {
          "1": "hsl(var(--chart-1) / <alpha-value>)",
          "2": "hsl(var(--chart-2) / <alpha-value>)",
          "3": "hsl(var(--chart-3) / <alpha-value>)",
          "4": "hsl(var(--chart-4) / <alpha-value>)",
          "5": "hsl(var(--chart-5) / <alpha-value>)",
          "6": "hsl(var(--chart-6) / <alpha-value>)",
          "7": "hsl(var(--chart-7) / <alpha-value>)",
          "8": "hsl(var(--chart-8) / <alpha-value>)",
          "9": "hsl(var(--chart-9) / <alpha-value>)",
          "10": "hsl(var(--chart-10) / <alpha-value>)",
        },
        sidebar: {
          DEFAULT: "hsl(var(--sidebar-background) / <alpha-value>)",
          foreground: "hsl(var(--sidebar-foreground) / <alpha-value>)",
          primary: "hsl(var(--sidebar-primary) / <alpha-value>)",
          "primary-foreground": "hsl(var(--sidebar-primary-foreground) / <alpha-value>)",
          accent: "hsl(var(--sidebar-accent) / <alpha-value>)",
          "accent-foreground": "hsl(var(--sidebar-accent-foreground) / <alpha-value>)",
          border: "hsl(var(--sidebar-border) / <alpha-value>)",
          ring: "hsl(var(--sidebar-ring) / <alpha-value>)",
        },
      },
      keyframes: {
        "accordion-down": {
          from: {
            height: "0",
          },
          to: {
            height: "var(--radix-accordion-content-height)",
          },
        },
        "accordion-up": {
          from: {
            height: "var(--radix-accordion-content-height)",
          },
          to: {
            height: "0",
          },
        },
      },
      animation: {
        "accordion-down": "accordion-down 0.2s ease-out",
        "accordion-up": "accordion-up 0.2s ease-out",
      },
    },
  },
  plugins: [require("tailwindcss-animate"), require("@tailwindcss/typography")],
} satisfies Config;
