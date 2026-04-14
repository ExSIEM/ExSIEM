#!/bin/bash
# ═══════════════════════════════════════════════════════════════════════════════
# ExSIEM Distribution Builder
# Creates deployment-ready packages that install WITHOUT internet access
#
# Usage:
#   ./scripts/build-dist.sh              # Build all packages
#   ./scripts/build-dist.sh tarball      # Just the tarball
#   ./scripts/build-dist.sh docker       # Just the Docker image
#
# Output:
#   dist/exsiem-X.Y.Z-linux-x64.tar.gz  — Full offline package (~100MB)
#   dist/exsiem-X.Y.Z-src.tar.gz        — Source-only (~4MB)
#   dist/exsiem-X.Y.Z-docker.tar.gz     — Docker image export (~300MB)
# ═══════════════════════════════════════════════════════════════════════════════

set -euo pipefail

VERSION=$(cat VERSION 2>/dev/null || echo "0.0.0")
DIST_DIR="dist"
BUILD_NAME="exsiem-${VERSION}"

echo "═══════════════════════════════════════════════════"
echo "  ExSIEM Distribution Builder v${VERSION}"
echo "═══════════════════════════════════════════════════"
echo ""

mkdir -p "$DIST_DIR"

# ── Source Package (what we ship now — lightweight) ───────────────────────────

build_source() {
    echo "📦 Building source package..."
    
    tar czf "${DIST_DIR}/${BUILD_NAME}-src.tar.gz" \
        --exclude='node_modules' \
        --exclude='.git' \
        --exclude='dist' \
        --exclude='*.gz' \
        --exclude='logs/*' \
        --exclude='attached_assets/*.zip' \
        --transform="s|^|${BUILD_NAME}/|" \
        .
    
    SRC_SIZE=$(du -h "${DIST_DIR}/${BUILD_NAME}-src.tar.gz" | cut -f1)
    echo "  ✅ Source: ${DIST_DIR}/${BUILD_NAME}-src.tar.gz (${SRC_SIZE})"
    echo "  ℹ️  Requires: npm install + npm run build on target"
}

# ── Full Offline Package (pre-built, includes node_modules) ──────────────────

build_tarball() {
    echo "📦 Building full offline package..."
    echo "  Installing dependencies..."
    npm ci --production=false 2>&1 | tail -1
    
    echo "  Building production assets..."
    npm run build 2>&1 | tail -3
    
    echo "  Packaging..."
    tar czf "${DIST_DIR}/${BUILD_NAME}-linux-x64.tar.gz" \
        --exclude='.git' \
        --exclude='dist' \
        --exclude='logs/*' \
        --exclude='attached_assets/*.zip' \
        --exclude='server/_deprecated' \
        --transform="s|^|${BUILD_NAME}/|" \
        package.json \
        package-lock.json \
        VERSION \
        README.md \
        CHANGELOG.md \
        ARCHITECTURE.md \
        exsiem-installer \
        exsiem-uninstaller \
        node_modules/ \
        dist/ \
        server/ \
        shared/ \
        client/ \
        migrations/ \
        scripts/ \
        deploy/ \
        docs/ \
        samples/ \
        tests/ \
        vite.config.ts \
        tsconfig.json \
        tailwind.config.ts \
        postcss.config.js \
        components.json \
        drizzle.config.ts \
        ecosystem.config.js
    
    FULL_SIZE=$(du -h "${DIST_DIR}/${BUILD_NAME}-linux-x64.tar.gz" | cut -f1)
    echo "  ✅ Full: ${DIST_DIR}/${BUILD_NAME}-linux-x64.tar.gz (${FULL_SIZE})"
    echo "  ℹ️  Deploys offline — no npm install needed"
}

# ── Docker Image Export ──────────────────────────────────────────────────────

build_docker() {
    echo "🐳 Building Docker image..."
    
    docker build -t "exsiem:${VERSION}" -f deploy/Dockerfile .
    docker save "exsiem:${VERSION}" | gzip > "${DIST_DIR}/${BUILD_NAME}-docker.tar.gz"
    
    DOCKER_SIZE=$(du -h "${DIST_DIR}/${BUILD_NAME}-docker.tar.gz" | cut -f1)
    echo "  ✅ Docker: ${DIST_DIR}/${BUILD_NAME}-docker.tar.gz (${DOCKER_SIZE})"
    echo "  ℹ️  Load with: docker load < ${BUILD_NAME}-docker.tar.gz"
}

# ── Build Selection ──────────────────────────────────────────────────────────

case "${1:-all}" in
    src|source)
        build_source
        ;;
    tarball|full)
        build_tarball
        ;;
    docker)
        build_docker
        ;;
    all)
        build_source
        echo ""
        build_tarball
        echo ""
        if command -v docker &>/dev/null; then
            build_docker
        else
            echo "⚠️  Docker not found — skipping Docker image"
        fi
        ;;
    *)
        echo "Usage: $0 [src|tarball|docker|all]"
        exit 1
        ;;
esac

echo ""
echo "═══════════════════════════════════════════════════"
echo "  Build complete. Packages in ${DIST_DIR}/"
echo "═══════════════════════════════════════════════════"
ls -lh "${DIST_DIR}/${BUILD_NAME}"*.tar.gz 2>/dev/null
