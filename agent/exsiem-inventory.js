/**
 * ExSIEM asset inventory collector.
 *
 * Native OS commands only (dpkg/rpm, ss/netstat, /etc/passwd, apt/yum,
 * iptables/firewalld/netsh) — no bundled binaries, no npm dependencies, so
 * this ships alongside exsiem-agent.js with nothing extra to install.
 * Every collector degrades to an empty/neutral result rather than throwing
 * when the underlying command isn't available.
 *
 * #StumpIndustriesLLC;)
 */

"use strict";

const fs = require("fs");
const os = require("os");
const { execSync } = require("child_process");
const deps = require("./exsiem-deps");

const PLATFORM = process.platform;

function safeExec(cmd, timeout = 5000) {
  try {
    return execSync(cmd, { encoding: "utf8", timeout });
  } catch (e) {
    // Some tools (yum check-update, grep, etc.) exit non-zero on a
    // meaningful "found something" result — still use whatever stdout
    // they produced before treating this as a hard failure.
    return (e && typeof e.stdout === "string") ? e.stdout : "";
  }
}

function collectPackages() {
  if (PLATFORM === "linux") {
    let out = safeExec("dpkg-query -W -f='${Package} ${Version}\\n' 2>/dev/null");
    if (out.trim()) {
      return out.trim().split("\n").map((l) => {
        const [name, version] = l.trim().split(/\s+/);
        return { name, version: version || null };
      });
    }
    out = safeExec("rpm -qa --qf '%{NAME} %{VERSION}-%{RELEASE}\\n' 2>/dev/null");
    if (out.trim()) {
      return out.trim().split("\n").map((l) => {
        const [name, version] = l.trim().split(/\s+/);
        return { name, version: version || null };
      });
    }
    return [];
  }
  if (PLATFORM === "darwin") {
    // Installed APPLICATIONS with their versions. `pkgutil --pkgs` lists bundle
    // identifiers and no version at all, which is unmatchable: a vulnerability
    // feed keys on product AND version, so an inventory without versions can
    // only ever say "Chrome is installed", never "this Chrome is vulnerable".
    const json = safeExec("system_profiler -json SPApplicationsDataType 2>/dev/null", 60000);
    if (json.trim()) {
      try {
        const parsed = JSON.parse(json);
        const apps = Array.isArray(parsed && parsed.SPApplicationsDataType) ? parsed.SPApplicationsDataType : [];
        const out = [];
        for (const app of apps) {
          const name = app && typeof app._name === "string" ? app._name.trim() : "";
          if (!name) continue;
          const version = typeof app.version === "string" && app.version.trim() ? app.version.trim() : null;
          out.push({ name, version });
          if (out.length >= 2000) break;
        }
        if (out.length > 0) return out;
      } catch {
        // Fall through to the identifier list rather than reporting nothing.
      }
    }
    const pkgs = safeExec("pkgutil --pkgs 2>/dev/null");
    return pkgs.trim() ? pkgs.trim().split("\n").map((name) => ({ name, version: null })) : [];
  }
  if (PLATFORM === "win32") {
    const out = safeExec(
      'powershell -NoProfile -Command "Get-Package | Select-Object Name,Version | ConvertTo-Csv -NoTypeInformation"',
      15000,
    );
    return out.trim().split("\n").slice(1)
      .map((l) => {
        const m = l.match(/^"(.*)","(.*)"$/);
        return m ? { name: m[1], version: m[2] || null } : null;
      })
      .filter(Boolean);
  }
  return [];
}

function collectListeningPorts() {
  if (PLATFORM === "win32") {
    const out = safeExec("netstat -ano -p TCP", 8000);
    const ports = [];
    for (const line of out.split("\n")) {
      if (!/LISTENING/i.test(line)) continue;
      const parts = line.trim().split(/\s+/);
      const addr = parts[1] || "";
      const port = addr.includes(":") ? parseInt(addr.split(":").pop(), 10) : null;
      if (port) ports.push({ port, protocol: "tcp" });
    }
    return dedupePorts(ports);
  }

  // The first two forms already restrict to listening sockets (-l). The third
  // does NOT: `netstat -an` prints ESTABLISHED connections too, and the old
  // parser took the first "port-like" number on every line — so an outbound
  // connection's ephemeral local port was reported as a listening port. An
  // inventory that invents open ports is worse than one that reports none.
  let out = safeExec("ss -tulnp 2>/dev/null");
  let listenOnly = true;
  if (!out.trim()) out = safeExec("netstat -tulnp 2>/dev/null");
  if (!out.trim()) { out = safeExec("netstat -an 2>/dev/null"); listenOnly = false; }

  const ports = [];
  for (const rawLine of out.split("\n")) {
    const line = rawLine.trim();
    if (!line) continue;
    const protocol = /^udp/i.test(line) ? "udp" : "tcp";
    // In the unfiltered fallback a TCP row counts only when it is LISTEN. UDP
    // is connectionless and has no state column, so "bound but not connected"
    // is what listening means — and that shows in the FOREIGN address column
    // being a wildcard. Keying on the foreign column rather than the local one
    // matters: a syslog receiver bound to one interface (10.0.0.5:514) is
    // listening just as much as one on 0.0.0.0, and testing the local address
    // for a wildcard would have silently dropped it.
    if (!listenOnly) {
      if (protocol === "tcp") {
        if (!/\bLISTEN(ING)?\b/i.test(line)) continue;
      } else if (!/\s(\*:\*|\*\.\*|0\.0\.0\.0:\*|\[?::\]?:\*)(\s|$)/i.test(line)) {
        continue;
      }
    }
    // Read the LOCAL address column, never the remote peer's.
    const m = line.match(/[.:](\d+)\s/);
    if (!m) continue;
    ports.push({ port: parseInt(m[1], 10), protocol });
  }
  return dedupePorts(ports);
}

function dedupePorts(ports) {
  const seen = new Set();
  return ports.filter((p) => {
    const key = `${p.protocol}:${p.port}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function collectUsers() {
  if (PLATFORM === "win32") {
    const userOut = safeExec("net user", 8000);
    const names = new Set();
    for (const line of userOut.split("\n")) {
      if (/command completed|user accounts|^-+$/i.test(line.trim()) || !line.trim()) continue;
      line.trim().split(/\s{2,}/).forEach((n) => { if (n) names.add(n.trim()); });
    }
    const adminOut = safeExec("net localgroup administrators", 8000);
    const admins = new Set(
      adminOut.split("\n")
        .map((l) => l.trim())
        .filter((l) => l && !/command completed|alias name|comment|members|^-+$/i.test(l)),
    );
    return Array.from(names).map((name) => ({ name, isAdmin: admins.has(name) }));
  }

  try {
    // Every account, including the service accounts whose shell is nologin.
    // Those used to be filtered out entirely, which is backwards for an audit:
    // an unexpected nologin account, or a service account that has quietly been
    // given a real shell, is exactly what a reviewer is looking for. They are
    // reported with canLogin:false rather than omitted.
    const passwd = fs.readFileSync("/etc/passwd", "utf8");
    const users = passwd.trim().split("\n")
      .map((line) => {
        const parts = line.split(":");
        return { name: parts[0], uid: parseInt(parts[2], 10), shell: parts[6] || "" };
      })
      .filter((u) => u.name);

    // Both groups, not the first that exists: a host can carry `sudo` and
    // `wheel` at once (RHEL-derived images with a Debian-style group added),
    // and short-circuiting on `sudo` hid every wheel member from the audit.
    const sudoers = new Set();
    for (const group of ["sudo", "wheel", "admin"]) {
      const members = safeExec(`getent group ${group} 2>/dev/null`).trim().split(":")[3];
      if (members) members.split(",").forEach((u) => { if (u.trim()) sudoers.add(u.trim()); });
    }

    return users.map((u) => ({
      name: u.name,
      uid: u.uid,
      shell: u.shell || null,
      canLogin: !/(nologin|\/false)$/.test(u.shell),
      isAdmin: u.uid === 0 || sudoers.has(u.name),
    }));
  } catch {
    return [];
  }
}

// Windows KB / update posture. Honest scope: OSV has no Windows-OS ecosystem,
// so we DON'T claim CVE coverage here. We report installed hotfix KBs, the OS
// build, and — when the Windows Update Agent can be queried — the list of
// *missing* (pending) updates so the server can surface them as
// "missing security updates" (inventory, not CVE matching).
function normalizeKb(kb) {
  if (!kb) return null;
  const first = String(kb).split(",")[0].trim();
  if (!first) return null;
  return /^KB/i.test(first) ? first.toUpperCase() : `KB${first}`;
}

function collectWindowsPatchStatus() {
  const hotfixOut = safeExec(
    'powershell -NoProfile -Command "Get-HotFix | Select-Object -ExpandProperty HotFixID"',
    15000,
  );
  const installedKbs = hotfixOut.trim().split(/\r?\n/).map((l) => l.trim()).filter((l) => /^KB/i.test(l));

  const buildOut = safeExec(
    'powershell -NoProfile -Command "[System.Environment]::OSVersion.Version.ToString()"',
    8000,
  );
  const osBuild = buildOut.trim().split(/\r?\n/)[0] || null;

  // Pending/missing updates via the Windows Update Agent COM API. This kicks
  // off an online scan that is slow and may be unavailable (WSUS policy, no
  // network, hardened builds). On ANY failure we report pendingAvailable:false
  // and the server emits no missing-update findings — we never fabricate a
  // clean bill of health from a scan that didn't actually run.
  let pending = [];
  let pendingAvailable = false;
  const psPending = [
    "$ErrorActionPreference='Stop';",
    "try{",
    "$s=New-Object -ComObject Microsoft.Update.Session;",
    "$r=$s.CreateUpdateSearcher().Search('IsInstalled=0 and IsHidden=0');",
    "$o=@();",
    "foreach($u in $r.Updates){$o+=[pscustomobject]@{kb=($u.KBArticleIDs -join ',');title=$u.Title;severity=$u.MsrcSeverity;classification=(($u.Categories|ForEach-Object{$_.Name}) -join '; ')}};",
    "@{available=$true;updates=@($o)}|ConvertTo-Json -Depth 4 -Compress",
    "}catch{@{available=$false}|ConvertTo-Json -Compress}",
  ].join("");
  const pendOut = safeExec(`powershell -NoProfile -Command "${psPending}"`, 90000);
  try {
    const parsed = JSON.parse(pendOut.trim());
    if (parsed && parsed.available) {
      pendingAvailable = true;
      const list = Array.isArray(parsed.updates) ? parsed.updates : (parsed.updates ? [parsed.updates] : []);
      pending = list.map((u) => ({
        kb: normalizeKb(u && u.kb),
        title: u && u.title ? String(u.title).slice(0, 300) : null,
        severity: u && u.severity ? String(u.severity) : null,
        classification: u && u.classification ? String(u.classification) : null,
      })).filter((u) => u.title || u.kb);
    }
  } catch {
    pendingAvailable = false;
  }

  return {
    packageManager: "windows-update",
    upgradable: pending.map((u) => u.kb || u.title).filter(Boolean),
    pending,
    pendingAvailable,
    installedKbs,
    recentlyInstalled: installedKbs.slice(0, 50),
    osBuild,
  };
}

function collectPatchStatus() {
  if (PLATFORM === "win32") {
    return collectWindowsPatchStatus();
  }

  let out = safeExec("apt list --upgradable 2>/dev/null | tail -n +2");
  if (out.trim()) {
    return { packageManager: "apt", upgradable: out.trim().split("\n").map((l) => l.split("/")[0]).filter(Boolean) };
  }

  out = safeExec("dnf check-update -q 2>/dev/null") || safeExec("yum check-update -q 2>/dev/null");
  if (out.trim()) {
    return {
      packageManager: "dnf/yum",
      upgradable: out.trim().split("\n").filter(Boolean).map((l) => l.split(/\s+/)[0]).filter((n) => n && !n.startsWith("Obsoleting")),
    };
  }

  return { packageManager: "unknown", upgradable: [] };
}

function collectFirewallStatus() {
  if (PLATFORM === "win32") {
    const out = safeExec("netsh advfirewall show allprofiles state", 8000);
    return { backend: "windows-firewall", active: /State\s+ON/i.test(out) };
  }

  let out = safeExec("firewall-cmd --state 2>/dev/null");
  if (out.trim()) return { backend: "firewalld", active: out.trim() === "running" };

  out = safeExec("ufw status 2>/dev/null");
  if (out.trim()) return { backend: "ufw", active: /Status:\s*active/i.test(out) };

  out = safeExec("iptables -L -n 2>/dev/null");
  if (out.trim()) {
    const hasFilteringRules = /Chain (INPUT|FORWARD|OUTPUT)/.test(out) && /DROP|REJECT/.test(out);
    return { backend: "iptables", active: hasFilteringRules };
  }

  return { backend: "unknown", active: null };
}

// Application-dependency (SCA) collection — off unless the agent enables it
// and passes roots. Delegates to exsiem-deps.js; never throws.
function collectDependencies(opts) {
  try {
    return deps.collectDependencies(opts || {});
  } catch (e) {
    return { dependencies: [], truncated: false, stats: { error: e && e.message ? e.message : String(e) }, warnings: [String(e && e.message ? e.message : e)] };
  }
}

// Describe the OS for the server-side vuln scanners. On Linux, os.type() is just
// "Linux" with no distro, so mapOsToEcosystem() can't pick an OSV ecosystem — read
// /etc/os-release PRETTY_NAME (e.g. "Ubuntu 22.04.3 LTS") so CVE correlation works.
// Falls back to os.type()+os.release() on any error or non-Linux platform.
function osDescription() {
  const fallback = `${os.type()} ${os.release()}`;
  if (os.platform() !== "linux") return fallback;
  try {
    const rel = fs.readFileSync("/etc/os-release", "utf8");
    const m = rel.match(/^PRETTY_NAME="?([^"\n]+)"?/m);
    if (m && m[1]) return `${m[1]} ${os.release()}`;
  } catch { /* fall through */ }
  return fallback;
}

function collectInventory() {
  return {
    hostname: os.hostname(),
    operatingSystem: osDescription(),
    packages: collectPackages(),
    ports: collectListeningPorts(),
    users: collectUsers(),
    patches: collectPatchStatus(),
    firewall: collectFirewallStatus(),
  };
}

module.exports = {
  collectInventory,
  collectPackages,
  collectListeningPorts,
  collectUsers,
  collectPatchStatus,
  collectFirewallStatus,
  collectDependencies,
};
