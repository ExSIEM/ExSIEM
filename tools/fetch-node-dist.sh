#!/usr/bin/env bash
#
# Populate the self-hosted Node.js cache that ExSIEM agent installers use on
# air-gapped / offline endpoints.
#
# The generated agent installers (Windows/Linux/macOS) download a private Node
# runtime when the endpoint has none. By default they pull it from nodejs.org,
# but they try the ExSIEM server's /downloads/node/ path FIRST. This script
# fills the directory that path serves from, so endpoints that can reach the
# ExSIEM server but not the public internet can still bootstrap Node.
#
# Run this ONCE on the ExSIEM server (with internet), then restart ExSIEM:
#
#   bash tools/fetch-node-dist.sh                 # -> ./node-dist
#   EXSIEM_NODE_DIST_DIR=/srv/node bash tools/fetch-node-dist.sh
#
# The Node version MUST match NODE_DIST_VERSION in server/agentInstaller.ts.
# When you bump that pin, re-run this script.

set -euo pipefail

# Keep in sync with NODE_DIST_VERSION in server/agentInstaller.ts.
NODE_VERSION="${NODE_VERSION:-v22.12.0}"
OUT_DIR="${EXSIEM_NODE_DIST_DIR:-$(pwd)/node-dist}"
BASE="https://nodejs.org/dist/${NODE_VERSION}"

# The arch/OS artifacts the installers may request. Trim this list if you only
# deploy to a subset of platforms (each tarball is ~30-50 MB).
# Must cover every arch the installers can request (their case-statements +
# the server's /downloads/node/ whitelist), else an air-gapped host of that
# arch 404s on the cache with no internet fallback.
ARTIFACTS=(
  "node-${NODE_VERSION}-linux-x64.tar.gz"
  "node-${NODE_VERSION}-linux-arm64.tar.gz"
  "node-${NODE_VERSION}-linux-armv7l.tar.gz"
  "node-${NODE_VERSION}-linux-ppc64le.tar.gz"
  "node-${NODE_VERSION}-linux-s390x.tar.gz"
  "node-${NODE_VERSION}-darwin-x64.tar.gz"
  "node-${NODE_VERSION}-darwin-arm64.tar.gz"
  "node-${NODE_VERSION}-win-x64.zip"
  "node-${NODE_VERSION}-win-arm64.zip"
  "node-${NODE_VERSION}-win-x86.zip"
)

DL() { curl -fSL "$1" -o "$2" 2>/dev/null || wget -O "$2" "$1"; }

if ! command -v sha256sum >/dev/null 2>&1; then
  echo "WARNING: sha256sum not found — cached Node artifacts will NOT be integrity-verified." >&2
  echo "         Install coreutils and re-run for checksum verification." >&2
fi

echo "Populating Node ${NODE_VERSION} cache in ${OUT_DIR}"
mkdir -p "$OUT_DIR"

# Checksums file first — installers verify downloads against it.
echo "  -> SHASUMS256.txt"
DL "${BASE}/SHASUMS256.txt" "${OUT_DIR}/SHASUMS256.txt"

ok=0
for a in "${ARTIFACTS[@]}"; do
  echo "  -> ${a}"
  if DL "${BASE}/${a}" "${OUT_DIR}/${a}"; then
    # Verify against the checksums file when sha256sum is available.
    if command -v sha256sum >/dev/null 2>&1; then
      want=$(awk -v f="$a" '$2==f {print $1}' "${OUT_DIR}/SHASUMS256.txt")
      got=$(sha256sum "${OUT_DIR}/${a}" | awk '{print $1}')
      # Fail closed. An empty $want (no entry in SHASUMS256.txt — a truncated or
      # substituted file) used to skip the check entirely; these binaries run
      # as root on every endpoint the cache serves.
      if [ -z "$want" ]; then
        echo "     ! SHASUMS256.txt has no entry for ${a} — removing (unverifiable)" >&2
        rm -f "${OUT_DIR}/${a}"
        continue
      fi
      if [ "$want" != "$got" ]; then
        echo "     ! checksum mismatch for ${a} — removing" >&2
        rm -f "${OUT_DIR}/${a}"
        continue
      fi
    fi
    ok=$((ok + 1))
  else
    echo "     (not available for this version — skipped)" >&2
    rm -f "${OUT_DIR}/${a}" 2>/dev/null || true
  fi
done

echo ""
echo "Done: ${ok}/${#ARTIFACTS[@]} artifacts cached in ${OUT_DIR}"
echo "Restart ExSIEM so it serves them at /downloads/node/."
echo "Endpoints without internet will now bootstrap Node from the ExSIEM server."
