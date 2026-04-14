#!/bin/bash
#
# ExSIEM Build Audit — Run after EVERY build before releasing a zip.
# Catches regressions in: installer, uninstaller, security middleware,
# authentication, logging, dead code, and frontend wiring.
#
# Usage: bash scripts/build-audit.sh
# Exit code 0 = all clear, 1 = failures found

# No set -e — we check return codes explicitly

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

PASS=0
FAIL=0
WARN=0
FAILURES=()

pass()  { PASS=$((PASS + 1)); echo -e "  ${GREEN}✅${NC} $1"; }
fail()  { FAIL=$((FAIL + 1)); FAILURES+=("$1"); echo -e "  ${RED}❌${NC} $1"; }
warn()  { WARN=$((WARN + 1)); echo -e "  ${YELLOW}⚠️${NC}  $1"; }

section() { echo -e "\n${CYAN}━━━ $1 ━━━${NC}"; }

# ══════════════════════════════════════════════════════════════════════════════
# 1. INSTALLER / UNINSTALLER
# ══════════════════════════════════════════════════════════════════════════════

section "Installer & Uninstaller"

# Syntax check
if bash -n exsiem-installer 2>/dev/null; then pass "Installer: bash syntax OK"
else fail "Installer: BASH SYNTAX ERROR"; fi

if bash -n exsiem-uninstaller 2>/dev/null; then pass "Uninstaller: bash syntax OK"
else fail "Uninstaller: BASH SYNTAX ERROR"; fi

# Version consistency
APP_VERSION=$(cat VERSION)
if grep -q "Installer v${APP_VERSION}" exsiem-installer 2>/dev/null; then pass "Installer banner matches VERSION file ($APP_VERSION)"
else fail "Installer banner does NOT match VERSION ($APP_VERSION)"; fi

if grep -q "# Version: ${APP_VERSION}" exsiem-installer 2>/dev/null; then pass "Installer header version matches"
else fail "Installer header version mismatch"; fi

if grep -q "# Version: ${APP_VERSION}" exsiem-uninstaller 2>/dev/null; then pass "Uninstaller header version matches"
else fail "Uninstaller header version mismatch"; fi

# Critical installer bugs (never regress on these)
if grep -q "^[[:space:]]*ufw --force reset" exsiem-installer 2>/dev/null; then fail "Installer: ufw --force reset FOUND (wipes customer rules!)"
else pass "Installer: no ufw --force reset"; fi

if grep -q "openssl rand -base64" exsiem-installer 2>/dev/null; then fail "Installer: base64 passwords (contain +/= special chars)"
else pass "Installer: passwords use hex (no special chars)"; fi

if grep -q 'userdel -r' exsiem-uninstaller 2>/dev/null; then fail "Uninstaller: userdel -r (can delete app dir)"
else pass "Uninstaller: userdel without -r (safe)"; fi

if grep -q "/tmp/cleanup" exsiem-uninstaller 2>/dev/null; then fail "Uninstaller: temp file cleanup in /tmp (exploit vector)"
else pass "Uninstaller: no /tmp temp files"; fi

# Uninstaller should NOT delete shared ports
if grep -q '"80/tcp"' exsiem-uninstaller 2>/dev/null || grep -q '"443/tcp"' exsiem-uninstaller 2>/dev/null; then
  # Check if it's in the removal array vs a comment
  if grep -A5 "exsiem_only_rules\|ufw_rules" exsiem-uninstaller | grep -q '"80\|"443'; then
    fail "Uninstaller: removes port 80/443 UFW rules (breaks other services)"
  else pass "Uninstaller: only removes ExSIEM-specific ports"; fi
else pass "Uninstaller: only removes ExSIEM-specific ports"; fi

# sysctl duplicate guard
if grep -q 'grep.*GPU/AI.*sysctl' exsiem-installer 2>/dev/null; then pass "Installer: sysctl duplicate check present"
else warn "Installer: sysctl append may create duplicates"; fi

# Docker group safety
if grep -q 'getent group docker' exsiem-installer 2>/dev/null; then pass "Installer: docker group check before usermod"
else warn "Installer: docker group added without checking if docker is installed"; fi

# ExecStart matches build
if grep -q 'dist/index.js' exsiem-installer 2>/dev/null; then pass "Installer: ExecStart points to dist/index.js"
else fail "Installer: ExecStart path may not match build output"; fi


# ══════════════════════════════════════════════════════════════════════════════
# 2. SECURITY — Authentication
# ══════════════════════════════════════════════════════════════════════════════

section "Security — Authentication"

for f in server/securityRoutes.ts server/enterpriseRoutes.ts server/integrationRoutes.ts \
         server/entityProfilingRoutes.ts server/mobileRoutes.ts; do
  [ ! -f "$f" ] && continue
  name=$(basename "$f")
  unprotected=$(grep -E 'router\.(get|post|put|patch|delete)\(' "$f" | grep "async" | grep -v "isAuthenticated" | wc -l)
  if [ "$unprotected" -gt 0 ]; then fail "$name: $unprotected routes WITHOUT isAuthenticated"
  else pass "$name: all routes authenticated"; fi
done

# Auth rate limiter on login/register
if grep -q "authRateLimiter.*login\|login.*authRateLimiter" server/localAuth.ts 2>/dev/null; then pass "Login endpoint has authRateLimiter"
else fail "Login endpoint MISSING authRateLimiter"; fi

if grep -q "authRateLimiter.*register\|register.*authRateLimiter" server/localAuth.ts 2>/dev/null; then pass "Register endpoint has authRateLimiter"
else fail "Register endpoint MISSING authRateLimiter"; fi

if grep -q "authRateLimiter.*mfa\|mfa.*authRateLimiter" server/localAuth.ts 2>/dev/null; then pass "MFA endpoint has authRateLimiter"
else fail "MFA endpoint MISSING authRateLimiter"; fi


# ══════════════════════════════════════════════════════════════════════════════
# 3. SECURITY — Middleware
# ══════════════════════════════════════════════════════════════════════════════

section "Security — Middleware"

if [ -f server/securityHardening.ts ]; then pass "securityHardening.ts exists"
else fail "securityHardening.ts MISSING"; fi

if grep -q "applySecurityMiddleware" server/routes.ts 2>/dev/null; then pass "Security middleware wired into app"
else fail "Security middleware NOT wired into app"; fi

if grep -q "enforceStartupSecurity" server/index.ts 2>/dev/null; then pass "Startup security check wired"
else fail "enforceStartupSecurity NOT called at startup"; fi

# Check each middleware exists
for mw in "securityHeaders" "sanitizeBody" "detectSQLInjection" "preventPathTraversal" "errorSanitizer" "requestId"; do
  if grep -q "function $mw\|export.*$mw" server/securityHardening.ts 2>/dev/null; then pass "Middleware: $mw defined"
  else fail "Middleware: $mw MISSING from securityHardening.ts"; fi
done

# Cookie security
if grep -q "httpOnly: true" server/auth.ts 2>/dev/null; then pass "Cookie: httpOnly=true"
else fail "Cookie: httpOnly NOT set"; fi

if grep -q "sameSite.*lax\|sameSite.*strict" server/auth.ts 2>/dev/null; then pass "Cookie: sameSite set"
else fail "Cookie: sameSite NOT set"; fi

# Request size limit
if grep -q 'limit.*"10mb"\|limit.*"5mb"\|limit.*"2mb"' server/index.ts 2>/dev/null; then pass "Request body limit ≤10mb"
else warn "Request body limit may be too large (check server/index.ts)"; fi


# ══════════════════════════════════════════════════════════════════════════════
# 4. CODE QUALITY — Console Pollution
# ══════════════════════════════════════════════════════════════════════════════

section "Code Quality — Logging"

err_count=$(grep -rn 'console\.error' server/ --include="*.ts" 2>/dev/null | grep -v _deprecated | wc -l)
log_count=$(grep -rn 'console\.log' server/ --include="*.ts" 2>/dev/null | grep -v _deprecated | grep -v vite.ts | wc -l)
warn_count=$(grep -rn 'console\.warn' server/ --include="*.ts" 2>/dev/null | grep -v _deprecated | wc -l)

if [ "$err_count" -eq 0 ]; then pass "console.error: 0"
else fail "console.error: $err_count (should be 0)"; fi

if [ "$log_count" -le 1 ]; then pass "console.log: $log_count (0-1 OK, vite.ts exempt)"
else fail "console.log: $log_count (should be ≤1)"; fi

if [ "$warn_count" -eq 0 ]; then pass "console.warn: 0"
else fail "console.warn: $warn_count (should be 0)"; fi


# ══════════════════════════════════════════════════════════════════════════════
# 5. CODE QUALITY — Dead Code & Proprietary References
# ══════════════════════════════════════════════════════════════════════════════

section "Code Quality — Dead Code & Branding"

prop_count=$(grep -rn 'SecureWatch\|Replit' server/ client/ 2>/dev/null | grep -v _deprecated | grep -v node_modules | wc -l)
if [ "$prop_count" -eq 0 ]; then pass "No proprietary refs (SecureWatch/Replit)"
else fail "Proprietary references found: $prop_count"; fi

# XSIAM is OK in comments comparing SIEMs, but not in actual code
xsiam_code=$(grep -rn 'XSIAM' server/ client/ 2>/dev/null | grep -v _deprecated | grep -v "comment\|Palo Alto=XQL\|SPL.*AQL.*XQL" | wc -l)
if [ "$xsiam_code" -eq 0 ]; then pass "No XSIAM code references"
else warn "XSIAM references: $xsiam_code (check they're only in comments)"; fi

random_count=$(grep -rn 'Math\.random' client/src/pages/ 2>/dev/null | wc -l)
if [ "$random_count" -eq 0 ]; then pass "No Math.random in frontend pages"
else fail "Math.random in pages: $random_count (fake data?)"; fi


# ══════════════════════════════════════════════════════════════════════════════
# 6. FRONTEND WIRING — Do new backend endpoints have UI?
# ══════════════════════════════════════════════════════════════════════════════

section "Frontend Wiring"

for ep in "/api/exql/execute" "/api/threat-intel/feeds" "/api/blade/detectors" \
          "/api/causality/analyze" "/api/ai-analyst/actions" "/api/custom-parsers" \
          "/api/saved-searches"; do
  refs=$(grep -rn "$ep" client/src/ 2>/dev/null | wc -l)
  if [ "$refs" -gt 0 ]; then pass "$ep → $refs frontend refs"
  else warn "$ep → no frontend consumer"; fi
done


# ══════════════════════════════════════════════════════════════════════════════
# 7. ENGINE INVENTORY — Are all engines started and stopped?
# ══════════════════════════════════════════════════════════════════════════════

section "Engine Lifecycle"

starts=$(grep -c 'start.*Engine\|start.*Pipeline\|start.*Monitor\|start.*Enforcement\|start.*Stitching\|start.*Tiering\|start.*Lifecycle\|start.*Refresh\|seedOutOfBox\|optimizeDatabase\|autoDiscover\|setCustomParser\|startCausality\|startThreat\|startSaved' server/index.ts 2>/dev/null || echo 0)
stops=$(grep -c 'stop.*Engine\|stop.*Pipeline\|stop.*Monitor\|stop.*Enforcement\|stop.*Stitching\|stop.*Tiering\|stop.*Lifecycle\|stop.*Refresh\|stop.*Parser\|stop.*Causality\|stop.*Intel\|stop.*Saved\|aiResourceManager' server/index.ts 2>/dev/null || echo 0)

# Trim (grep -c returns just a number but let's be safe)
starts=$(echo "$starts" | xargs)
stops=$(echo "$stops" | xargs)

if [ "$starts" -ge 14 ]; then pass "Startup engines: $starts (≥14)"
else fail "Startup engines: $starts (expected ≥14)"; fi

if [ "$stops" -ge 10 ]; then pass "Shutdown hooks: $stops (≥10)"
else fail "Shutdown hooks: $stops (expected ≥10)"; fi


# ══════════════════════════════════════════════════════════════════════════════
# 8. VERSION CONSISTENCY
# ══════════════════════════════════════════════════════════════════════════════

section "Version Consistency"

pkg_version=$(grep '"version"' package.json | head -1 | grep -oP '"\d+\.\d+\.\d+"' | tr -d '"')
file_version=$(cat VERSION)

if [ "$pkg_version" = "$file_version" ]; then pass "package.json ($pkg_version) = VERSION ($file_version)"
else fail "Version mismatch: package.json=$pkg_version, VERSION=$file_version"; fi


# ══════════════════════════════════════════════════════════════════════════════
# 9. WEBSOCKET — Correct signature (3-arg, not 2-arg)
# ══════════════════════════════════════════════════════════════════════════════

section "WebSocket Calls"

wrong_ws=$(grep -rn '(wsManager as any)' server/ --include="*.ts" 2>/dev/null | grep -v _deprecated | wc -l)
if [ "$wrong_ws" -eq 0 ]; then pass "No (wsManager as any) casts"
else fail "WebSocket: $wrong_ws wrong (wsManager as any) casts"; fi

# ══════════════════════════════════════════════════════════════════════════════
# TYPESCRIPT COMPILATION CHECK (#51) — catches real syntax/type errors
# This is the check that would have caught every latent bug in v0.8.1
# ══════════════════════════════════════════════════════════════════════════════
echo -e "\n${CYAN}━━━ TypeScript Compilation ━━━${NC}"
if command -v npx >/dev/null 2>&1 && [ -d "node_modules" ]; then
  ts_errors=$(npx tsc --noEmit 2>&1 | grep -c "error TS[0-9]" || true)
  # Filter out environment-only errors (missing @types packages in CI)
  real_errors=$(npx tsc --noEmit 2>&1 | grep "error TS[0-9]" | grep -vE "Cannot find type definition|baseUrl.*deprecated|TS2688|TS5101" | wc -l)
  if [ "$real_errors" -eq 0 ]; then
    pass "TypeScript compiles cleanly (source code)"
  else
    fail "TypeScript: $real_errors source code errors"
    npx tsc --noEmit 2>&1 | grep "error TS[0-9]" | grep -vE "Cannot find type definition|baseUrl.*deprecated" | head -5
  fi
else
  echo -e "  ${YELLOW}⚠${NC} tsc skipped — node_modules not present (run npm install first)"
fi


# ══════════════════════════════════════════════════════════════════════════════
# RESULTS
# ══════════════════════════════════════════════════════════════════════════════

echo ""
echo -e "${CYAN}═══════════════════════════════════════════════════${NC}"
echo -e "  Results: ${GREEN}$PASS passed${NC}, ${RED}$FAIL failed${NC}, ${YELLOW}$WARN warnings${NC}"
echo -e "${CYAN}═══════════════════════════════════════════════════${NC}"

if [ "$FAIL" -gt 0 ]; then
  echo ""
  echo -e "${RED}FAILURES:${NC}"
  for f in "${FAILURES[@]}"; do
    echo -e "  ${RED}❌${NC} $f"
  done
  echo ""
  echo -e "${RED}BUILD NOT READY FOR RELEASE${NC}"
  exit 1
fi

if [ "$WARN" -gt 0 ]; then
  echo -e "\n${YELLOW}Warnings present — review before release${NC}"
fi

echo -e "\n${GREEN}✅ Build audit passed — ready for release${NC}"
exit 0
