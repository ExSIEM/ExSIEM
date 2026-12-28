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
import { existsSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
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

/** Longest temp root a browser profile can sit under and still fit Chromium's Unix socket path (~104 bytes in all). */
export const SHORT_TMP_MAX = 40;

/**
 * Run a browser launch with a SHORT temporary directory.
 *
 * Chromium puts a `SingletonSocket` under its profile directory, and a Unix
 * socket path is limited to about 104 bytes. A tester who points TMPDIR inside
 * the checkout — to keep test artifacts in one ignored place — gets a profile
 * path longer than that, and Chromium aborts with "Socket path too long" before
 * any assertion runs: three browser files failed that way in the release report
 * on c209b38, with nothing wrong on the pages they test.
 *
 * So when the temp root is long, the launch (the profile the driver creates,
 * and the browser's own environment) gets a short one under /tmp; everything
 * else in the test keeps the tester's TMPDIR.
 */
export async function withShortTmp<T>(launch: (env: NodeJS.ProcessEnv) => Promise<T>, current: string = tmpdir()): Promise<T> {
  if (process.platform === "win32" || current.length <= SHORT_TMP_MAX) return launch(process.env);
  const short = mkdtempSync("/tmp/exb-");
  const saved = { TMPDIR: process.env.TMPDIR, TMP: process.env.TMP, TEMP: process.env.TEMP };
  process.env.TMPDIR = process.env.TMP = process.env.TEMP = short;
  try { return await launch({ ...process.env }); }
  finally {
    for (const [k, v] of Object.entries(saved)) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
  }
}

