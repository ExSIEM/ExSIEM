#!/usr/bin/env node
/**
 * Records which commit a build was made from, in dist/build-info.json.
 *
 * The version number is cut by the release tool and several commits ship under
 * one number, so "2.1406.0" did not say which code a server was running — a
 * release report on c209b38 could not tell from the screen whether it was
 * looking at the commit it had been given. The build now writes the commit
 * beside the version: Vite reads this file for the shell (`v2.1406.0 · c209b38`)
 * and GET /api/health returns it as `build`.
 *
 * Where the commit comes from, in order: BUILD_COMMIT (an image build has no
 * .git — pass `--build-arg BUILD_COMMIT=$(git rev-parse HEAD)`), GITHUB_SHA
 * (CI), then git itself. A tree with uncommitted changes is marked `dirty`.
 * None of them: the file says so and the screens show the version alone.
 * Never fails a build.
 */
const { execFileSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

function buildInfo(root, env = process.env, git = (args) => execFileSync("git", args, { cwd: root, stdio: ["ignore", "pipe", "ignore"], timeout: 5000 }).toString().trim()) {
  const clean = (s) => (/^[0-9a-f]{7,40}$/i.test(String(s || "").trim()) ? String(s).trim().toLowerCase() : "");
  let commit = clean(env.BUILD_COMMIT) || clean(env.GITHUB_SHA);
  let dirty = false;
  if (!commit) {
    try {
      commit = clean(git(["rev-parse", "HEAD"]));
      if (commit) dirty = git(["status", "--porcelain", "--untracked-files=no"]) !== "";
    } catch { commit = ""; }
  }
  return { commit, short: commit.slice(0, 7), dirty };
}

if (require.main === module) {
  const root = path.resolve(__dirname, "..");
  const info = buildInfo(root);
  try {
    fs.mkdirSync(path.join(root, "dist"), { recursive: true });
    fs.writeFileSync(path.join(root, "dist", "build-info.json"), JSON.stringify(info) + "\n");
    console.log(`build-info: ${info.short ? `${info.short}${info.dirty ? " (with uncommitted changes)" : ""}` : "commit unknown"}`);
  } catch (e) {
    console.warn(`build-info: could not write dist/build-info.json (${e.code || e.message}) — the build goes on without it`);
  }
}

module.exports = { buildInfo };
