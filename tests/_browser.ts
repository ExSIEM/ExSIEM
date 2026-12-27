/** ExSIEM — release regression test. */
/**
 * Which browser a browser test launches — one answer for all of them.
 *
 * Each browser test looked in one place (/opt/pw-browsers/chromium) and
 * otherwise fell back to Playwright's packaged download. On a host with a
 * system Chromium and no Playwright download the tests failed with "Executable
 * doesn't exist" — while a browser sat at /usr/bin/chromium (release report on
 * 2.1406.0: two "failures" that were this).
 *
 * Order: an explicit setting; the sandbox image's path; Playwright's own
 * download when it is there (what CI installs, and what the pixel checks were
 * tuned on — a system Chrome must not displace it); then the usual system
 * locations.
 */
import { existsSync } from "node:fs";
import { chromium } from "playwright-core";

export const SANDBOX_BROWSER = "/opt/pw-browsers/chromium";
export const BROWSER_CANDIDATES: readonly string[] = [
  "/usr/bin/chromium", "/usr/bin/chromium-browser", "/snap/bin/chromium",
  "/usr/bin/google-chrome", "/usr/bin/google-chrome-stable",
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "/Applications/Chromium.app/Contents/MacOS/Chromium",
];

/** The executable to launch, or undefined to let Playwright use its own download. */
export function browserExecutable(
  env: Record<string, string | undefined> = process.env, exists: (p: string) => boolean = existsSync, packaged: string | undefined = packagedBrowser(),
): string | undefined {
  for (const name of ["EXSIEM_TEST_CHROMIUM", "CHROME_BIN"]) {
    const p = env[name];
    if (p && exists(p)) return p;
  }
  if (exists(SANDBOX_BROWSER)) return SANDBOX_BROWSER;
  if (packaged && exists(packaged)) return undefined; // Playwright's own: launch with no executablePath
  return BROWSER_CANDIDATES.find((p) => exists(p));
}

/** Where Playwright expects its downloaded Chromium, whether or not it is there. */
function packagedBrowser(): string | undefined {
  try { return chromium.executablePath() || undefined; } catch { return undefined; }
}

/** Launch options for a test browser: the given args, plus the executable when one was found. */
export function browserLaunchOptions(args: string[] = ["--no-sandbox"]): { args: string[]; executablePath?: string } {
  const executablePath = browserExecutable();
  return executablePath ? { args, executablePath } : { args };
}

/** What to tell someone whose host has no browser at all. */
export const NO_BROWSER_HELP =
  "No Chromium was found. Install one (`npx playwright install chromium`, or your system's chromium package), " +
  "or point EXSIEM_TEST_CHROMIUM at an existing Chrome/Chromium executable.";
