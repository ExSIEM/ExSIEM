/**
 * Do not download a browser when installing dependencies.
 *
 * WHY THIS FILE EXISTS. puppeteer is a devDependency, used only by the QA scan
 * tools in tools/ (ui-smoke, page-crash-scan, …). The ExSIEM server never loads
 * it. Its postinstall downloads Chrome and chrome-headless-shell, and when that
 * download arrives truncated — a flaky link, a proxy that mangles it — the
 * postinstall exits non-zero, npm treats the WHOLE install as failed and stops:
 *
 *   npm error path /opt/exsiem/node_modules/puppeteer
 *   npm error Error: Failed to set up chrome-headless-shell v148.0.7778.97!
 *     - DefaultProvider: end of central directory record signature not found
 *
 * vite is then never installed, `npm run build` dies with "vite: not found",
 * the service will not start, and `exsiem-rollback` dies at the same step
 * because it runs the same npm. That happened on a production install: a SIEM
 * down, and its recovery path disabled, by a package production does not run.
 *
 * install.sh, exsiem-update and exsiem-rollback all pass
 * PUPPETEER_SKIP_DOWNLOAD=1 now. This file is the belt to that pair of braces,
 * and it is the half that reaches further: those three scripts are GENERATED at
 * install time and frozen on disk, so a server still running an older
 * exsiem-update does not have their guard — but it does rsync this file in with
 * the rest of the source before it runs npm. An `npm install` typed by hand
 * picks it up too.
 *
 * To get the browser on a machine that wants it (to run the tools/ scanners):
 *
 *   npx puppeteer browsers install chrome
 *
 * PUPPETEER_SKIP_DOWNLOAD=0 in the environment also overrides this file —
 * environment variables win over the config in getConfiguration().
 */
module.exports = {
  skipDownload: true,
};
