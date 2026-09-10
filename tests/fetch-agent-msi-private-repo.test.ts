/**
 * The MSI fetch must work when the repository is PRIVATE.
 *
 * A private repo's release assets are not served from the public
 * `/releases/download/` URL. GitHub answers 404 with the body "Not Found" —
 * for an asset that exists and is complete. Measured against this repository's
 * own v2.1269.0, whose ExSIEMAgent-1.29.6.msi is 26,832,896 bytes and
 * `state: "uploaded"`: an unauthenticated GET returned 9 bytes of "Not Found".
 *
 * That is the worst shape a failure can take here, because it is
 * INDISTINGUISHABLE from the honest "no release carries the MSI yet" — which is
 * exactly what the script reported, and what the Agents page then told the
 * operator. The fix is to use a credential when one exists, and to say which of
 * the two happened when nothing works.
 *
 * The credential is looked up in the order a server actually has one:
 *   EXSIEM_RELEASE_TOKEN → GITHUB_TOKEN → the git credential helper this host
 *   already clones the private repo with (so a working install needs no new
 *   configuration).
 *
 * Run: npx tsx tests/fetch-agent-msi-private-repo.test.ts
 */
import { execFileSync } from "child_process";
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: boolean, msg: string) => {
  if (c) { passed++; console.log(`  ✅ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ❌ ${msg}`); }
};

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const SCRIPT = join(ROOT, "tools", "fetch-agent-msi.sh");
const src = readFileSync(SCRIPT, "utf8");

console.log("\n── a credential is resolved, in the order a server has one ──");
{
  ok(/EXSIEM_RELEASE_TOKEN/.test(src) && /GITHUB_TOKEN/.test(src) && /git credential fill/.test(src),
    "all three sources are consulted (explicit token, GITHUB_TOKEN, the git credential helper)");

  // Behavioural, not textual: run the resolver itself with each environment.
  const probe = (env: NodeJS.ProcessEnv) =>
    execFileSync("bash", ["-c",
      // Pull just the function out and call it, so the probe cannot be satisfied
      // by the string appearing somewhere else in the file.
      `sed -n '/^gh_token() {/,/^}/p' ${JSON.stringify(SCRIPT)} > /tmp/_ghtok.sh; . /tmp/_ghtok.sh; gh_token`,
    ], { encoding: "utf8", env: { ...process.env, ...env } }).trim();

  ok(probe({ EXSIEM_RELEASE_TOKEN: "tok-explicit", GITHUB_TOKEN: "tok-github" }) === "tok-explicit",
    "EXSIEM_RELEASE_TOKEN wins over GITHUB_TOKEN");
  ok(probe({ EXSIEM_RELEASE_TOKEN: "", GITHUB_TOKEN: "tok-github" }) === "tok-github",
    "…GITHUB_TOKEN is used when the explicit one is unset");
}

console.log("\n── the authenticated path runs BEFORE the public URL ──");
{
  const apiAt = src.indexOf('API_DL "v${PLATFORM_VERSION}"');
  const publicAt = src.indexOf('base="https://github.com/${RELEASE_REPO}/releases/download/');
  ok(apiAt > 0 && publicAt > 0 && apiAt < publicAt,
    "the API download is attempted first — trying the public URL first would report 'no release carries it' about a release that does");
  ok(/Accept: application\/octet-stream/.test(src),
    "the asset is requested as octet-stream, which is what makes the API return bytes rather than JSON");
  ok(/releases\/assets\//.test(src),
    "…via the asset endpoint, the only one that serves a private repo's asset");
}

console.log("\n── the token never leaks ──");
{
  // A token echoed into the log is a token in the journal, in a support bundle,
  // and in whatever the operator pastes into an issue.
  const echoesToken = /echo[^\n]*\$\{?(EXSIEM_RELEASE_TOKEN|GITHUB_TOKEN|tok)\b/.test(src);
  ok(!echoesToken, "no echo prints the token");
  // Scoped to the ABSENCE of the bad form, not the presence of the good one:
  // this file makes two authenticated calls, so "a header exists somewhere" is
  // satisfied by the other one. Proved: with the asset download rewritten to
  // https://$tok@api.github.com/... the presence-only assertion still passed.
  ok(!/\$\{?tok\}?@/.test(src),
    "the token is never interpolated into a URL — a URL reaches the proxy log, the shell history and `ps`");
  // Line-based: `curl [^\n]*\$tok` stops AT the first $tok, so the closing quote
  // of the header falls outside the match and every call reads as header-less.
  const authedCurls = src.split("\n").filter((l) => /\bcurl\b/.test(l) && /\$tok/.test(l));
  ok(authedCurls.length >= 2 && authedCurls.every((l) => /-H "Authorization: Bearer \$tok"/.test(l)),
    `every curl that uses the token passes it as a header (${authedCurls.length} such calls)`);
}

console.log("\n── a failure says WHICH failure it is ──");
{
  ok(/may be PRIVATE/.test(src) && /EXSIEM_RELEASE_TOKEN=<github token>/.test(src),
    "with no credential, the message names the private-repo case and how to supply a token");
  ok(/no release has published the MSI for agent/.test(src),
    "…and still names the other cause it cannot distinguish from the outside");
}

console.log("\n── verification stayed fail-closed ──");
{
  ok(/refusing to cache an unverified package/.test(src),
    "a missing .sha256 still aborts rather than caching unverified bytes");
  ok(/Checksum mismatch for \$ASSET/.test(src),
    "a mismatch still aborts");
}

console.log(`\n  Private-repo MSI fetch: ${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("\nFAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("✅ The MSI fetch authenticates when it can, and explains itself when it cannot.");
