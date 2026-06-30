/**
 * ExSIEM asset inventory collector.
 *
 * Native OS commands only (dpkg/rpm, ss/netstat, /etc/passwd, apt/yum,
 * iptables/firewalld/netsh) — no bundled binaries, no npm dependencies, so
 * this ships alongside exsiem-agent.js with nothing extra to install.
 * Every collector degrades to an empty/neutral result rather than throwing
 * when the underlying command isn't available.
 */

"use strict";

const fs = require("fs");
const os = require("os");
const { execSync } = require("child_process");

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
    const out = safeExec("pkgutil --pkgs 2>/dev/null");
    return out.trim() ? out.trim().split("\n").map((name) => ({ name, version: null })) : [];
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

  let out = safeExec("ss -tulnp 2>/dev/null");
  if (!out.trim()) out = safeExec("netstat -tulnp 2>/dev/null");
  if (!out.trim()) out = safeExec("netstat -an 2>/dev/null");

  const ports = [];
  for (const line of out.split("\n")) {
    const m = line.match(/[.:](\d+)\s/);
    if (!m) continue;
    const protocol = /^udp/i.test(line.trim()) ? "udp" : "tcp";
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
    const passwd = fs.readFileSync("/etc/passwd", "utf8");
    const users = passwd.trim().split("\n")
      .map((line) => {
        const parts = line.split(":");
        return { name: parts[0], uid: parseInt(parts[2], 10), shell: parts[6] || "" };
      })
      .filter((u) => u.name && !/nologin|false$/.test(u.shell));

    let sudoers = new Set();
    const sudoOut = safeExec("getent group sudo 2>/dev/null") || safeExec("getent group wheel 2>/dev/null");
    const members = sudoOut.trim().split(":")[3];
    if (members) members.split(",").forEach((u) => sudoers.add(u.trim()));

    return users.map((u) => ({ name: u.name, uid: u.uid, isAdmin: u.uid === 0 || sudoers.has(u.name) }));
  } catch {
    return [];
  }
}

function collectPatchStatus() {
  if (PLATFORM === "win32") {
    const out = safeExec(
      'powershell -NoProfile -Command "Get-HotFix | Select-Object -First 50 HotFixID | ConvertTo-Csv -NoTypeInformation"',
      15000,
    );
    const installed = out.trim().split("\n").slice(1).map((l) => l.replace(/"/g, "")).filter(Boolean);
    return { packageManager: "windows-update", upgradable: [], recentlyInstalled: installed };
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

function collectInventory() {
  return {
    hostname: os.hostname(),
    operatingSystem: `${os.type()} ${os.release()}`,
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
};
