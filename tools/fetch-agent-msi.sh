#!/usr/bin/env bash
#
# Cache the Windows agent MSI on this ExSIEM server so the Agents page can hand
# Windows users an installer package instead of a PowerShell script.
#
# The MSI is built by CI on a Windows runner (.github/workflows/agent-msi.yml),
# attached to each GitHub Release, and copied to the PUBLIC release repository
# (shared/brand.ts BRAND_RELEASE_REPO_*, by publish-public-release.yml) — which
# is where this downloads it from, with no credential. ExSIEM's own repository
# is private during the beta and is never downloaded from. Nothing on a Linux
# server can build the MSI.
# This script fetches the one matching THIS checkout's agent version, verifies
# it against the published SHA-256, and drops it where the server serves it
# from (/downloads/agent/ExSIEMAgent.msi, and — with msitools installed —
# per-agent copies with the URL and key baked in from the Agents page).
#
#   bash tools/fetch-agent-msi.sh                    # from the release for VERSION
#   bash tools/fetch-agent-msi.sh --from ./ExSIEMAgent-1.29.7.msi   # a file you already have
#   EXSIEM_AGENT_DIST_DIR=/srv/exsiem/agent-dist bash tools/fetch-agent-msi.sh
#
# The public release repository needs no credential, and none is sent to it.
# A PRIVATE mirror (EXSIEM_RELEASE_REPO) needs one. Release assets on a private repo are
# NOT downloadable from the public /releases/download/ URL — GitHub answers 404,
# body "Not Found", which is indistinguishable from "no release carries it yet"
# (measured against this repository's own v2.1269.0, whose asset exists and is
# 26.8 MB). So a token is used when one is available, and the failure message
# says which of the two happened. In order:
#   EXSIEM_RELEASE_TOKEN, then GITHUB_TOKEN, then the git credential helper
#   this host already uses to clone the repo — so a server that can `git clone`
#   a private ExSIEM needs no new configuration.
#
# Then restart ExSIEM. install.sh and exsiem-update run this best-effort on
# internet-connected hosts; air-gapped hosts use --from.
#
# EXIT CODES install.sh and exsiem-update read: 0 cached; 3 release downloads
# are switched off on this host (EXSIEM_RELEASE_DOWNLOADS=off, or
# BRAND_RELEASE_DOWNLOADS in shared/brand.ts) — no network request was made;
# 4 the public repository has no release carrying this package YET (it is
# published once CI signs it). Both are reported as skips, not failures.
# Anything else is a failure. --from works whatever the switch says.
#
# FAILS CLOSED on verification. A checksum file that cannot be fetched, or that
# carries no entry for the package, aborts — the same rule the agent installers
# apply to the Node runtime, for the same reason: this file is executed as
# SYSTEM on every Windows endpoint it reaches.
#
# The checksum proves the bytes arrived intact. It does not prove WHO produced
# them: the .sha256 comes from the same release as the package, so whoever can
# publish one can publish both. When the build is Authenticode-signed with the
# organisation's own certificate (.github/workflows/agent-msi.yml), set
#   EXSIEM_MSI_EXPECTED_SIGNER=<the certificate's CN>
# and the package is cached only if `osslsigncode verify` accepts its signature
# and that CN is the signer — a second trust domain, independent of release
# authority. Fail-closed once set: a missing osslsigncode, an unsigned package
# or a different signer all abort.
#
# --from IS THE WEAKEST PATH, AND NO LONGER THE LOOSEST (2.1339.0 audit, M-07).
# A file handed to this script directly has no release behind it at all. Until
# now a --from package with no sidecar printed one WARNING line and was cached
# as UNVERIFIED anyway, and the signer check stayed optional there too — so the
# documented air-gap procedure installed a SYSTEM-level package on the strength
# of a filename. --from now requires BOTH: a .sha256 beside the file, and
# EXSIEM_MSI_EXPECTED_SIGNER naming the publisher it must have come from.
#
# There is exactly one way past that, for developing ExSIEM itself:
#   EXSIEM_MSI_ALLOW_UNVERIFIED=yes-i-am-developing-exsiem
# Disabled by default, spelled so nobody sets it by accident, and every run it
# permits says UNVERIFIED in the output. It is not a deployment setting.

set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${EXSIEM_AGENT_DIST_DIR:-$here/agent-dist}"
# The development-only override (see the header). Compared against the whole
# token, so a truthy "1" or "true" does nothing.
DEV_OVERRIDE_TOKEN="yes-i-am-developing-exsiem"
DEV_UNVERIFIED=0
if [ "${EXSIEM_MSI_ALLOW_UNVERIFIED:-}" = "$DEV_OVERRIDE_TOKEN" ]; then DEV_UNVERIFIED=1; fi
# owner/repo the releases live under: the PUBLIC release repository. Override
# for a fork or a private mirror.
#
# READ FROM SOURCE, for the same reason the two versions below are: shared/brand.ts
# is the one place a repository owner is written. This default was its own
# literal, and it still said `Arkus626` long after the source repository moved to
# the ExSIEM organisation — on the script that downloads a Windows installer,
# where a stale owner is a redirect away from a repository someone else controls.
_brand="$here/shared/brand.ts"
_repo_owner="$(sed -nE 's/^export const BRAND_RELEASE_REPO_OWNER = "([^"]+)";.*/\1/p' "$_brand" 2>/dev/null | head -1)"
_repo_name="$(sed -nE 's/^export const BRAND_RELEASE_REPO_NAME = "([^"]+)";.*/\1/p' "$_brand" 2>/dev/null | head -1)"
[ -n "$_repo_owner" ] && [ -n "$_repo_name" ] || {
  echo "Could not read BRAND_RELEASE_REPO_OWNER/BRAND_RELEASE_REPO_NAME from shared/brand.ts" >&2; exit 1; }
PUBLIC_RELEASE_REPO="$_repo_owner/$_repo_name"
RELEASE_REPO="${EXSIEM_RELEASE_REPO:-$PUBLIC_RELEASE_REPO}"
# Whether release downloads are on (see the header): the build's answer from
# shared/brand.ts, unless this host says otherwise.
_release_default="$(sed -nE 's/^export const BRAND_RELEASE_DOWNLOADS = (true|false);.*/\1/p' "$_brand" 2>/dev/null | head -1)"
[ -n "$_release_default" ] || { echo "Could not read BRAND_RELEASE_DOWNLOADS from shared/brand.ts" >&2; exit 1; }
case "$(printf '%s' "${EXSIEM_RELEASE_DOWNLOADS:-}" | tr '[:upper:]' '[:lower:]')" in
  on|true|1|yes)  RELEASE_DOWNLOADS=true ;;
  off|false|0|no) RELEASE_DOWNLOADS=false ;;
  *)              RELEASE_DOWNLOADS="$_release_default" ;;
esac

# Both versions are READ FROM SOURCE, never restated: the agent version names
# the asset, the platform version names the release tag.
AGENT_VERSION="$(sed -nE 's/^export const AGENT_VERSION = "([^"]+)";.*/\1/p' "$here/server/agentInstaller.ts" | head -1)"
PLATFORM_VERSION="$(tr -d '[:space:]' < "$here/VERSION")"
[ -n "$AGENT_VERSION" ] || { echo "Could not read AGENT_VERSION from server/agentInstaller.ts" >&2; exit 1; }
[ -n "$PLATFORM_VERSION" ] || { echo "Could not read VERSION" >&2; exit 1; }

ASSET="ExSIEMAgent-${AGENT_VERSION}.msi"
FROM=""
while [ $# -gt 0 ]; do
  case "$1" in
    --from) [ $# -ge 2 ] || { echo "--from requires a path or URL" >&2; exit 1; }; FROM="$2"; shift 2 ;;
    -h|--help) sed -n '2,56p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 1 ;;
  esac
done

command -v sha256sum >/dev/null 2>&1 || { echo "sha256sum is required (coreutils)" >&2; exit 1; }
DL() { curl -fsSL "$1" -o "$2" 2>/dev/null || wget -qO "$2" "$1"; }

# The credential, if this host has one. Never printed, never written to disk.
# `git credential fill` is the same store git itself reads to clone the repo, so
# an install that can pull a private ExSIEM can also fetch its release assets.
gh_token() {
  if [ -n "${EXSIEM_RELEASE_TOKEN:-}" ]; then printf '%s' "$EXSIEM_RELEASE_TOKEN"; return; fi
  if [ -n "${GITHUB_TOKEN:-}" ]; then printf '%s' "$GITHUB_TOKEN"; return; fi
  command -v git >/dev/null 2>&1 || return 0

  # IT MUST NEVER ASK. `git credential fill` prompts for a username and password
  # when no stored credential answers, and it prompts on /dev/tty — which
  # `2>/dev/null` does not touch. This script is run BY THE INSTALLER, so that
  # prompt stops an install dead. Observed on a real install:
  #
  #     [INFO]  Caching the Windows agent MSI from the GitHub Release...
  #     Username for 'https://github.com':
  #     Password for 'https://…@github.com':
  #
  # three times, in the middle of an unattended run. Worse than the wait: under
  # `curl … | sudo bash` there is no human on that terminal and `read` consumes
  # the next lines of the INSTALLER'S OWN SOURCE as the answer.
  #
  # GIT_TERMINAL_PROMPT=0 makes git fail instead of asking. GIT_ASKPASS wins
  # over core.askPass, so a configured GUI helper cannot open a dialog either,
  # and DISPLAY= stops an X askpass being found at all. A credential HELPER
  # (store, cache, libsecret) still answers silently — which is the whole point
  # of asking git in the first place.
  #
  # The timeout is the backstop: a helper that hangs (a locked keyring, a
  # credential manager waiting on a browser) would otherwise hang the install
  # with no prompt to explain it.
  _cred_timeout=""
  command -v timeout >/dev/null 2>&1 && _cred_timeout="timeout 15"
  printf 'protocol=https\nhost=github.com\n\n' \
    | GIT_TERMINAL_PROMPT=0 GIT_ASKPASS=/bin/true SSH_ASKPASS=/bin/true DISPLAY='' \
      $_cred_timeout git credential fill 2>/dev/null \
    | sed -n 's/^password=//p' | head -1
}

# Download a release asset BY NAME through the API, authenticated. The public
# /releases/download/ URL cannot serve a private repo's asset at all, so this is
# the only path that works there. Two calls: resolve the asset id from the
# release, then request the asset with Accept: application/octet-stream, which
# is what makes GitHub return the bytes rather than the JSON description.
#
# The id is parsed with python3 — the same interpreter install.sh already relies
# on — because a release body is prose written by humans and can contain any
# punctuation, including text that a grep/sed parse would mistake for an asset
# entry. If python3 is absent this returns non-zero and the caller falls back to
# the public URL, which is correct for a public repository.
API_DL() {   # $1 = tag ("latest" for the newest), $2 = asset name, $3 = output
  local tag="$1" name="$2" out="$3" tok url id
  # The public release repository needs no credential, so none is sent to it:
  # this host's git credential is for cloning ExSIEM, not for anything else.
  [ "$RELEASE_REPO" != "$PUBLIC_RELEASE_REPO" ] || return 1
  tok="$(gh_token)"; [ -n "$tok" ] || return 1
  command -v python3 >/dev/null 2>&1 || return 1
  if [ "$tag" = "latest" ]; then url="https://api.github.com/repos/${RELEASE_REPO}/releases/latest"
  else url="https://api.github.com/repos/${RELEASE_REPO}/releases/tags/${tag}"; fi
  id="$(curl -fsSL -H "Authorization: Bearer $tok" -H "Accept: application/vnd.github+json" "$url" 2>/dev/null \
        | ASSET_NAME="$name" python3 -c 'import json,os,sys
try:
    rel = json.load(sys.stdin)
except Exception:
    sys.exit(0)
want = os.environ["ASSET_NAME"]
for a in rel.get("assets") or []:
    if a.get("name") == want and a.get("state") == "uploaded":
        print(a.get("id", "")); break')"
  [ -n "$id" ] || return 1
  curl -fsSL -H "Authorization: Bearer $tok" -H "Accept: application/octet-stream" \
       "https://api.github.com/repos/${RELEASE_REPO}/releases/assets/${id}" -o "$out" 2>/dev/null
}

mkdir -p "$OUT_DIR"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT

if [ -n "$FROM" ]; then
  # A file the operator already has (downloaded from the Actions artifact, or
  # carried onto an air-gapped host). The sidecar is picked up here if it is
  # beside the file; the verification block below REQUIRES it, and requires
  # EXSIEM_MSI_EXPECTED_SIGNER as well, unless the development-only override is
  # set (audit M-07 — this path used to warn and cache anyway).
  case "$FROM" in
    http://*|https://*) echo "  -> $FROM"; DL "$FROM" "$tmp/$ASSET" || { echo "Download failed" >&2; exit 1; }
                        DL "$FROM.sha256" "$tmp/$ASSET.sha256" || true ;;
    *) [ -f "$FROM" ] || { echo "No such file: $FROM" >&2; exit 1; }
       cp "$FROM" "$tmp/$ASSET"; [ -f "$FROM.sha256" ] && cp "$FROM.sha256" "$tmp/$ASSET.sha256" || true ;;
  esac
else
  if [ "$RELEASE_DOWNLOADS" != "true" ]; then
    # Before ANY network call: this host does not download releases.
    echo "Not fetched: release downloads are switched off on this server (EXSIEM_RELEASE_DOWNLOADS=off)."
    echo "Windows endpoints use ExSIEMAgent.exe (built on this server) or the PowerShell installer."
    echo "A package you already have:  bash tools/fetch-agent-msi.sh --from /path/to/$ASSET"
    exit 3
  fi
  echo "Fetching $ASSET for ExSIEM v${PLATFORM_VERSION} from ${RELEASE_REPO}"
  got_it=""
  # AUTHENTICATED FIRST when a credential exists. On a private repository the
  # public URL below returns 404 with the body "Not Found" for an asset that is
  # present and complete, so trying it first would report "no release carries
  # the MSI" about a release that does.
  if [ -z "$got_it" ] && API_DL "v${PLATFORM_VERSION}" "$ASSET" "$tmp/$ASSET"; then
    echo "  -> release v${PLATFORM_VERSION} (authenticated)"
    API_DL "v${PLATFORM_VERSION}" "$ASSET.sha256" "$tmp/$ASSET.sha256" || true
    got_it=1
  fi
  if [ -z "$got_it" ] && API_DL "latest" "$ASSET" "$tmp/$ASSET"; then
    echo "  -> the latest release (authenticated; not on v${PLATFORM_VERSION})"
    API_DL "latest" "$ASSET.sha256" "$tmp/$ASSET.sha256" || true
    got_it=1
  fi
  if [ -z "$got_it" ]; then
    base="https://github.com/${RELEASE_REPO}/releases/download/v${PLATFORM_VERSION}"
    echo "  -> $base/$ASSET"
    if DL "$base/$ASSET" "$tmp/$ASSET"; then got_it=1; else
      # The exact tag may predate MSI publishing. The newest release that carries
      # this agent version is equally correct — the asset is named by AGENT
      # version, and that changes rarely.
      base="https://github.com/${RELEASE_REPO}/releases/latest/download"
      echo "  (not on v${PLATFORM_VERSION}; trying the latest release)"
      echo "  -> $base/$ASSET"
      DL "$base/$ASSET" "$tmp/$ASSET" && got_it=1
    fi
    [ -n "$got_it" ] && { DL "$base/$ASSET.sha256" "$tmp/$ASSET.sha256" || {
      echo "Could not fetch $ASSET.sha256 — refusing to cache an unverified package." >&2; exit 1; }; }
  fi
  if [ -z "$got_it" ]; then
    # NOT PUBLISHED YET is not a fault. The public repository answers 404 for a
    # package no release carries — the normal state until CI signs the MSI —
    # and that must not read as a broken install. Told apart from "nothing
    # answered" by the status code, not by the failure.
    _code="$(curl -sSL -o /dev/null -w '%{http_code}' "https://github.com/${RELEASE_REPO}/releases/latest/download/$ASSET" 2>/dev/null || true)"
    if [ "$_code" = "404" ] && [ "$RELEASE_REPO" = "$PUBLIC_RELEASE_REPO" ]; then
      echo "Not published yet: no release on ${RELEASE_REPO} carries $ASSET."
      echo "It is published there once CI signs the MSI. Windows endpoints use ExSIEMAgent.exe (built on this server) meanwhile."
      exit 4
    fi
    echo "" >&2
    echo "Could not download $ASSET from GitHub Releases (${RELEASE_REPO})." >&2
    if [ -z "$(gh_token)" ] && [ "$RELEASE_REPO" != "$PUBLIC_RELEASE_REPO" ]; then
      echo "" >&2
      echo "NO CREDENTIAL WAS AVAILABLE, and ${RELEASE_REPO} may be PRIVATE — a private repo's" >&2
      echo "release assets are not served from the public /releases/download/ URL, which answers" >&2
      echo "404 whether the asset exists or not. If it is private, give this host a token:" >&2
      echo "  EXSIEM_RELEASE_TOKEN=<github token> bash tools/fetch-agent-msi.sh" >&2
      echo "(a token with read access to the repository; the git credential this host clones with" >&2
      echo " is used automatically when one is stored)." >&2
    fi
    echo "" >&2
    echo "Otherwise no release has published the MSI for agent ${AGENT_VERSION} yet, or this host" >&2
    echo "has no internet access. Download it from the release page or the 'Agent MSI' workflow" >&2
    echo "artifact and run:" >&2
    echo "  bash tools/fetch-agent-msi.sh --from /path/to/$ASSET" >&2
    exit 1
  fi
  [ -s "$tmp/$ASSET.sha256" ] || {
    echo "Could not fetch $ASSET.sha256 — refusing to cache an unverified package." >&2; exit 1; }
fi

if [ -f "$tmp/$ASSET.sha256" ]; then
  want="$(awk '{print $1}' "$tmp/$ASSET.sha256" | head -1)"
  got="$(sha256sum "$tmp/$ASSET" | awk '{print $1}')"
  [ -n "$want" ] || { echo "$ASSET.sha256 carries no hash — refusing to cache an unverified package." >&2; exit 1; }
  [ "$want" = "$got" ] || { echo "Checksum mismatch for $ASSET (want $want, got $got) — aborting." >&2; exit 1; }
  echo "  verified sha256 $got"
elif [ "$DEV_UNVERIFIED" = 1 ]; then
  echo "  WARNING: no .sha256 beside the supplied file, and EXSIEM_MSI_ALLOW_UNVERIFIED is set" >&2
  echo "           — caching this package UNVERIFIED. Never do this on a server." >&2
else
  # Audit M-07. This used to be a warning. The package installs a SYSTEM-level
  # scheduled task on every Windows endpoint it reaches, and without the sidecar
  # nothing at all has been checked about the bytes — not their integrity, not
  # their origin.
  echo "No $ASSET.sha256 beside the supplied file — refusing to cache an unverified package." >&2
  echo "Copy the .sha256 sidecar from the release (or the 'Agent MSI' workflow artifact, which" >&2
  echo "carries both) next to the file and re-run. For local ExSIEM development only:" >&2
  echo "  EXSIEM_MSI_ALLOW_UNVERIFIED=$DEV_OVERRIDE_TOKEN bash tools/fetch-agent-msi.sh --from ..." >&2
  exit 1
fi

# Audit M-07, the other half. A checksum authenticates nobody: the sidecar
# travels with the package, so on the --from path — where there is no release
# authority behind either — the operator must also say whose signature the file
# is supposed to carry. The release path already fails closed on a missing
# sidecar; this makes the locally supplied path prove publisher as well as
# integrity.
if [ -n "$FROM" ] && [ -z "${EXSIEM_MSI_EXPECTED_SIGNER:-}" ] && [ "$DEV_UNVERIFIED" != 1 ]; then
  echo "EXSIEM_MSI_EXPECTED_SIGNER is not set, and --from supplies a package with no release behind it." >&2
  echo "A SHA-256 sidecar proves the bytes are intact, not who produced them — and this package" >&2
  echo "installs a SYSTEM-level scheduled task. Name the publisher it must carry:" >&2
  echo "  EXSIEM_MSI_EXPECTED_SIGNER='Example Corp' bash tools/fetch-agent-msi.sh --from $FROM" >&2
  echo "(the CN of the code-signing certificate .github/workflows/agent-msi.yml signed it with;" >&2
  echo " osslsigncode must be installed). For local ExSIEM development only:" >&2
  echo "  EXSIEM_MSI_ALLOW_UNVERIFIED=$DEV_OVERRIDE_TOKEN ..." >&2
  exit 1
fi

# Sanity: an MSI is an OLE compound document and starts with D0 CF 11 E0.
magic="$(head -c 4 "$tmp/$ASSET" | od -An -tx1 | tr -d ' \n')"
[ "$magic" = "d0cf11e0" ] || { echo "$ASSET is not an MSI (bad magic $magic) — a proxy or catch-all page answered instead." >&2; exit 1; }

# Authenticode signer check — optional, fail-closed once asked for (see the
# header). Applies to the --from path too: the file is what is being trusted,
# not where it came from.
if [ -n "${EXSIEM_MSI_EXPECTED_SIGNER:-}" ]; then
  want_cn="$EXSIEM_MSI_EXPECTED_SIGNER"
  command -v osslsigncode >/dev/null 2>&1 || {
    echo "EXSIEM_MSI_EXPECTED_SIGNER is set but osslsigncode is not installed — refusing to cache an unverified package (apt install osslsigncode)." >&2; exit 1; }
  # Exit status AND the verdict line: osslsigncode has printed per-signature
  # results and still exited 0 in some versions, so neither alone is trusted.
  # (No pipelines here: under pipefail a reader that stops early can turn a
  # match into a failure, and this check must not fail for a reason of its own.)
  sig_rc=0
  sig_out="$(osslsigncode verify -in "$tmp/$ASSET" 2>&1)" || sig_rc=$?
  case "$sig_out" in
    *"Signature verification: ok"*) ;;
    *) sig_rc=$(( sig_rc == 0 ? 1 : sig_rc )) ;;
  esac
  if [ "$sig_rc" -ne 0 ]; then
    echo "$ASSET has no valid Authenticode signature (osslsigncode exit $sig_rc) — refusing to cache it because EXSIEM_MSI_EXPECTED_SIGNER is set." >&2
    tail -n 5 <<< "$sig_out" >&2
    exit 1
  fi
  # The signer's subject as osslsigncode prints it, the first one after the
  # "Signer's certificate" heading: "Subject: /C=US/O=Example/CN=Example Corp".
  signer_subject="$(awk '/Signer.s certificate/ { in_signer = 1 }
                         in_signer && sub(/^[[:space:]]*Subject:[[:space:]]*/, "") { print; exit }' <<< "$sig_out")"
  [ -n "$signer_subject" ] || { echo "Could not read the signer subject from osslsigncode's output — refusing to cache $ASSET." >&2; exit 1; }
  # A valid signature from the wrong certificate is exactly what a compromised
  # release path would produce, so the CN has to match, whole and exactly, in
  # either subject spelling (slash-separated or comma-separated).
  case "$signer_subject" in
    *"/CN=$want_cn"|*"/CN=$want_cn/"*|"CN=$want_cn"|"CN=$want_cn,"*|*", CN=$want_cn"|*", CN=$want_cn,"*) ;;
    *) echo "$ASSET was signed by '$signer_subject', not by CN=$want_cn (EXSIEM_MSI_EXPECTED_SIGNER) — refusing to cache it." >&2; exit 1 ;;
  esac
  echo "  verified Authenticode signature by CN=$want_cn"
fi

install -m 0644 "$tmp/$ASSET" "$OUT_DIR/$ASSET"
[ -f "$tmp/$ASSET.sha256" ] && install -m 0644 "$tmp/$ASSET.sha256" "$OUT_DIR/$ASSET.sha256" || true
echo ""
echo "Cached $OUT_DIR/$ASSET ($(du -h "$OUT_DIR/$ASSET" | cut -f1))"
if command -v msibuild >/dev/null 2>&1; then
  echo "msitools present: the Agents page will bake each agent's URL and key into its MSI."
else
  echo "msitools NOT present: the Agents page can serve the generic MSI for msiexec/GPO, but"
  echo "per-agent downloads will fall back to the PowerShell script. Install it: apt install msitools"
fi
echo "Restart ExSIEM to serve it."
