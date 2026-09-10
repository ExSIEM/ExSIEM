#!/usr/bin/env bash
#
# Cache the Windows agent MSI on this ExSIEM server so the Agents page can hand
# Windows users an installer package instead of a PowerShell script.
#
# The MSI is built by CI on a Windows runner (.github/workflows/agent-msi.yml)
# and attached to each GitHub Release; nothing on a Linux server can build it.
# This script fetches the one matching THIS checkout's agent version, verifies
# it against the published SHA-256, and drops it where the server serves it
# from (/downloads/agent/ExSIEMAgent.msi, and — with msitools installed —
# per-agent copies with the URL and key baked in from the Agents page).
#
#   bash tools/fetch-agent-msi.sh                    # from the release for VERSION
#   bash tools/fetch-agent-msi.sh --from ./ExSIEMAgent-1.29.6.msi   # a file you already have
#   EXSIEM_AGENT_DIST_DIR=/srv/exsiem/agent-dist bash tools/fetch-agent-msi.sh
#
# Then restart ExSIEM. install.sh and exsiem-update run this best-effort on
# internet-connected hosts; air-gapped hosts use --from.
#
# FAILS CLOSED on verification. A checksum file that cannot be fetched, or that
# carries no entry for the package, aborts — the same rule the agent installers
# apply to the Node runtime, for the same reason: this file is executed as
# SYSTEM on every Windows endpoint it reaches.

set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${EXSIEM_AGENT_DIST_DIR:-$here/agent-dist}"
# owner/repo the releases live under. Override for a fork or a private mirror.
RELEASE_REPO="${EXSIEM_RELEASE_REPO:-Arkus626/ExSIEM-fixed}"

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
    -h|--help) sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 1 ;;
  esac
done

command -v sha256sum >/dev/null 2>&1 || { echo "sha256sum is required (coreutils)" >&2; exit 1; }
DL() { curl -fsSL "$1" -o "$2" 2>/dev/null || wget -qO "$2" "$1"; }

mkdir -p "$OUT_DIR"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT

if [ -n "$FROM" ]; then
  # A file the operator already has (downloaded from the Actions artifact, or
  # carried onto an air-gapped host). Verified against a sidecar .sha256 when
  # one is beside it; otherwise recorded as unverified, loudly.
  case "$FROM" in
    http://*|https://*) echo "  -> $FROM"; DL "$FROM" "$tmp/$ASSET" || { echo "Download failed" >&2; exit 1; }
                        DL "$FROM.sha256" "$tmp/$ASSET.sha256" || true ;;
    *) [ -f "$FROM" ] || { echo "No such file: $FROM" >&2; exit 1; }
       cp "$FROM" "$tmp/$ASSET"; [ -f "$FROM.sha256" ] && cp "$FROM.sha256" "$tmp/$ASSET.sha256" || true ;;
  esac
else
  base="https://github.com/${RELEASE_REPO}/releases/download/v${PLATFORM_VERSION}"
  echo "Fetching $ASSET for ExSIEM v${PLATFORM_VERSION} from ${RELEASE_REPO}"
  echo "  -> $base/$ASSET"
  if ! DL "$base/$ASSET" "$tmp/$ASSET"; then
    # The exact tag may predate MSI publishing. The newest release that carries
    # this agent version is equally correct — the asset is named by AGENT
    # version, and that changes rarely.
    base="https://github.com/${RELEASE_REPO}/releases/latest/download"
    echo "  (not on v${PLATFORM_VERSION}; trying the latest release)"
    echo "  -> $base/$ASSET"
    DL "$base/$ASSET" "$tmp/$ASSET" || {
      echo "" >&2
      echo "Could not download $ASSET from GitHub Releases." >&2
      echo "Either no release has published the MSI for agent ${AGENT_VERSION} yet, or this host has no" >&2
      echo "internet access. Download it from the 'Agent MSI' workflow artifact and run:" >&2
      echo "  bash tools/fetch-agent-msi.sh --from /path/to/$ASSET" >&2
      exit 1; }
  fi
  DL "$base/$ASSET.sha256" "$tmp/$ASSET.sha256" || {
    echo "Could not fetch $ASSET.sha256 — refusing to cache an unverified package." >&2; exit 1; }
fi

if [ -f "$tmp/$ASSET.sha256" ]; then
  want="$(awk '{print $1}' "$tmp/$ASSET.sha256" | head -1)"
  got="$(sha256sum "$tmp/$ASSET" | awk '{print $1}')"
  [ -n "$want" ] || { echo "$ASSET.sha256 carries no hash — refusing to cache an unverified package." >&2; exit 1; }
  [ "$want" = "$got" ] || { echo "Checksum mismatch for $ASSET (want $want, got $got) — aborting." >&2; exit 1; }
  echo "  verified sha256 $got"
else
  echo "  WARNING: no .sha256 beside the supplied file — cached UNVERIFIED (from --from)." >&2
fi

# Sanity: an MSI is an OLE compound document and starts with D0 CF 11 E0.
magic="$(head -c 4 "$tmp/$ASSET" | od -An -tx1 | tr -d ' \n')"
[ "$magic" = "d0cf11e0" ] || { echo "$ASSET is not an MSI (bad magic $magic) — a proxy or catch-all page answered instead." >&2; exit 1; }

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
