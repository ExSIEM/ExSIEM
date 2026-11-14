// Default log-gate rules shipped out of the box.
//
// Currently ships one policy: VMware noise reduction. ESXi/vCenter emit an
// enormous volume of operational logs (vMotion, task/DVPort/heartbeat/perf
// chatter) that carry no security value. Per the common SIEM policy, only their
// AUTHENTICATION events (logins, lockouts, permission/privilege changes) are
// security-relevant — including successful logins, which score as low-value and
// would otherwise be dropped by the gate's scorer.
//
// Implementation: a higher-priority KEEP rule for VMware auth + a lower-priority
// DROP rule for everything else from VMware. VMware is identified by its daemon
// process names (vpxa/hostd/vpxd/vmkernel/…) — NOT the word "vmware" — so a
// non-VMware security alert that merely mentions VMware is never dropped.
//
// Both rules are visible and can be disabled in Log Sources → Stored & Dropped if an
// operator wants the full VMware firehose.

interface SeedGateRule {
  name: string;
  description: string;
  type: "keep" | "drop";
  pattern: string;      // regex (case-insensitive) applied to the raw log line
  source?: string | null;
  category?: string | null;
  priority: number;     // lower = evaluated first
}

// VMware daemon/process names that only appear in genuine VMware logs.
const VMWARE_DAEMONS = "vpxa|hostd|vpxd|vmkernel|vobd|rhttpproxy|fdm|vmauthd|vsanmgmtd|sfcbd|nfcd|dcui|vpxuser|vmkwarning";

export const DEFAULT_GATE_RULES: SeedGateRule[] = [
  {
    name: "VMware — keep authentication",
    description:
      "Always store VMware/ESXi/vCenter authentication events (logins incl. successful, lockouts, permission & privilege changes). Evaluated before the VMware drop rule.",
    type: "keep",
    priority: 10,
    // No trailing \b on the keyword group so stems match inflections
    // ("authentic" → "Authentication", "logon" → "logon/logged on").
    // dcui (ESXi Direct Console UI) MUST be here even though it's a drop-listed
    // daemon: it is the hypervisor's physical/remote console LOGIN path, so it
    // emits authentication events. Every other auth-capable daemon appears in
    // both lists so the keep rule rescues its logins while the drop rule
    // discards its noise; dcui was left out of the keep list, so all DCUI
    // console logins (prime forensic evidence) were silently dropped by the
    // priority-20 daemon-only drop rule.
    pattern:
      "\\b(?:vpxa|hostd|vpxd|vmauthd|sso|rhttpproxy|dcui)\\b.*\\b(?:authentic|logon|login|logged|logoff|session|signon|sign-on|password|credential|account|permission|privilege|accepted|denied|locked)",
  },
  {
    name: "VMware — keep host hardening changes and attack records",
    description:
      "Always store the VMware/ESXi records the shipped detections read: SSH or the ESXi Shell switched on, lockdown mode changed, the host firewall or syslog changed, a VIB installed, the host's own esx.audit / esx.problem events, a VMSA advisory, and encryption of datastore files. Evaluated before the VMware drop rule.",
    type: "keep",
    priority: 12,
    // Measured 2026-11-14: the drop rule below discarded "SSH access has been
    // enabled", "lockdown mode disabled" and an encryptor writing .vmdk.args —
    // the steps of an ESXi ransomware intrusion — because none of them is an
    // authentication event, which is all the rule above keeps.
    pattern:
      `\\b(?:${VMWARE_DAEMONS})\\b.*(?:\\bSSH\\b|ESXi Shell|lockdown|esx\\.(?:audit|problem)\\.|VMSA-\\d|exploit|encrypt|ransom|\\.args\\b|firewall|\\bvib\\b|esxcli|syslog)`,
  },
  {
    name: "VMware — drop operational noise",
    description:
      "Drop high-volume VMware operational logs (vMotion, task/DVPort/heartbeat/perf chatter) that carry no security value. Authentication is kept by the higher-priority rule above. Disable this to ingest all VMware logs.",
    type: "drop",
    priority: 20,
    pattern: `\\b(?:${VMWARE_DAEMONS})\\b`,
  },
];

/**
 * Seed the default gate rules into every tenant (top-up by name, like the
 * correlation-rule seeder): tenants missing a default rule get it, fully-seeded
 * tenants are a no-op. Safe to run on every boot.
 */
export async function seedDefaultGateRules(): Promise<{ seeded: number; skipped: number }> {
  const { db } = await import("./db");
  const { gateRules, tenants } = await import("@shared/schema");
  const { inArray } = await import("drizzle-orm");
  const { createChildLogger } = await import("./logger");
  const { probe, takeCapped } = await import("./sweepCoverage");
  const glog = createChildLogger("gate-seed");

  let seeded = 0, skipped = 0;
  try {
    const allTenants = takeCapped(
      await db.select({ id: tenants.id }).from(tenants).limit(probe(5000)),
      5000, "default-gate-rules:tenants", "tenant",
    ) as Array<{ id: string }>;
    if (allTenants.length === 0) return { seeded: 0, skipped: 0 };
    const tenantIds = allTenants.map((t: { id: string }) => t.id);

    const existing = await db
      .select({ tenantId: gateRules.tenantId, name: gateRules.name })
      .from(gateRules)
      .where(inArray(gateRules.tenantId, tenantIds));
    const have = new Map<string, Set<string>>();
    for (const r of existing as Array<{ tenantId: string | null; name: string }>) {
      if (!r.tenantId) continue;
      let s = have.get(r.tenantId);
      if (!s) { s = new Set<string>(); have.set(r.tenantId, s); }
      s.add(r.name);
    }

    const rows = allTenants.flatMap((t: { id: string }) => {
      const hs = have.get(t.id) ?? new Set<string>();
      return DEFAULT_GATE_RULES
        .filter((r: SeedGateRule) => !hs.has(r.name))
        .map(r => ({
          tenantId: t.id, name: r.name, description: r.description, type: r.type,
          pattern: r.pattern, source: r.source ?? null, category: r.category ?? null,
          priority: r.priority, isEnabled: true,
        }));
    });
    skipped = tenantIds.length * DEFAULT_GATE_RULES.length - rows.length;

    if (rows.length > 0) {
      await db.insert(gateRules).values(rows as any).onConflictDoNothing();
      seeded = rows.length;
      // Drop the in-memory tenant-rule cache for the tenants we just seeded so
      // the new rules take effect immediately. The seeder writes straight to the
      // DB (unlike the API, which invalidates on write), so without this the 5-min
      // cache would keep the gate running rule-less until it expired.
      const { invalidateTenantRuleCache } = await import("./logGate");
      const touched = new Set(rows.map(r => r.tenantId));
      for (const tid of touched) invalidateTenantRuleCache(tid as string);
      glog.info(`[Seed] Seeded ${rows.length} default gate rule(s) across ${touched.size} tenant(s)`);
    }
  } catch (err: any) {
    glog.error(`[Seed] default gate rules failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
  }
  return { seeded, skipped };
}
