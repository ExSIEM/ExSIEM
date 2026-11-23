// ── Free threat-intelligence feed catalogue ──────────────────────────────────
//
// The install shipped with two feeds, both from abuse.ch, both seeded silently
// into every tenant. That is a thin starting point for a SIEM whose whole
// premise is matching observed traffic against known-bad indicators, and it left
// the operator to find, format and register everything else by hand.
//
// This is the list an analyst would otherwise assemble themselves: public feeds,
// no payment, and — where marked — no account either. It exists as DATA rather
// than as a pile of URLs pasted into the seeder so that each feed can carry the
// things a SIEM actually needs to know about it:
//
//   * WHO published it, so an indicator's provenance survives into the alert.
//   * How much to TRUST it. A curated botnet-C2 list and a broad
//     scanner/attacker list are both useful and are not the same evidence; a
//     blanket confidence of 80 for everything (which is what the abuse.ch
//     parser hardcoded) makes the number meaningless.
//   * What it actually CONTAINS — addresses, networks, URLs, domains, hashes —
//     because the parser needs a type hint for lines it cannot classify.
//   * Whether it needs a KEY. Several well-known "free" feeds now require a
//     free account; registering one without a key produces an authentication
//     error, not indicators, and the operator deserves to know which before
//     enabling it rather than after.
//   * Its LICENCE, because shipping a feed into someone's product is a
//     redistribution question and "it was on the internet" is not an answer.
//
// HONESTY NOTE, and it matters for how you read `verified` below: the
// environment this catalogue was written in blocks outbound access to nearly
// every one of these hosts (the egress proxy answers 403 to CONNECT), so those
// URLs were never fetched here. They are recorded from published documentation, not
// from a response. `verified: false` says exactly that — on every entry but the
// few whose host IS reachable from here, which say `verified: true` and keep the
// fetched body's head under tests/fixtures/feed-samples/ as the evidence. The
// product treats an unreachable feed as an error the operator can see —
// server/threatIntelHub.ts marks the feed `error` with the HTTP status rather
// than reporting a successful poll of nothing.

import type { NormalizedIOC, ThreatFeed } from "./threatIntelHub";

export interface CatalogueFeed {
  /** Stable identifier. Used by the enable-from-catalogue API; never renamed. */
  key: string;
  name: string;
  publisher: string;
  type: ThreatFeed["type"];
  url: string;
  /**
   * What the list contains. Drives the parser's fallback type for a line it
   * cannot classify on its own — the reason a single-purpose list can be
   * ingested at all.
   */
  indicator: NormalizedIOC["type"];
  /**
   * How much this source is worth, 0-100, as a per-feed judgement rather than a
   * constant. A tight, human-curated C2 list is not the same evidence as a
   * high-volume list of hosts that touched a honeypot once.
   */
  confidence: number;
  threatLevel: NormalizedIOC["threatLevel"];
  tags: string[];
  /** Redistribution terms as published. Empty string means "not stated". */
  licence: string;
  /**
   * True when the publisher requires an account/API key. A feed marked true is
   * NEVER seeded automatically: it would poll, fail authentication, and sit in
   * the feed list as a red error nobody asked for.
   */
  requiresKey: boolean;
  /** Seeded into a new tenant automatically. Only no-key, broadly-useful feeds. */
  seededByDefault: boolean;
  /**
   * Whether this URL was fetched and its format confirmed FROM THIS REPOSITORY's
   * test environment. False everywhere today — see the honesty note above. It is
   * a field rather than a comment so a future session with egress can flip it
   * per feed as it confirms them, and so nothing here can quietly imply a
   * verification that never happened.
   */
  verified: boolean;
  notes: string;
}

/**
 * abuse.ch introduced authenticated downloads for its feeds. A poll without a
 * key may return an HTTP error or a login page rather than indicators — which
 * the parser correctly refuses to turn into IOCs, so the failure is visible as
 * an errored feed rather than as silent under-detection. The key is free; it is
 * pasted into the feed's API-key field, and feedAuthHeaders() sends it as
 * abuse.ch's `Auth-Key` header.
 */
export const ABUSECH_KEY_NOTE =
  "abuse.ch requires a free Auth-Key for downloads. Add one in the feed's API key field; without it the poll fails visibly rather than ingesting nothing quietly.";

/**
 * What every ThreatDefence entry says about itself. The publisher's lists carry
 * only its medium- and high-confidence indicators and drop an address 180 days
 * after it was reported; it also states that none of its content has been run
 * against a captured intrusion.
 */
export const AGENTIC_NOTE =
  "From ThreatDefence's public agentic-attack-detections set: medium- and high-confidence indicators only, addresses dropped 180 days after they were reported. The publisher marks the set experimental, so it is offered here and not enabled for you.";

export const FEED_CATALOGUE: CatalogueFeed[] = [
  // ── Botnet command-and-control ─────────────────────────────────────────────
  {
    key: "abusech-feodo-c2",
    name: "abuse.ch Feodo Tracker (botnet C2 IPs)",
    publisher: "abuse.ch",
    type: "abusech",
    url: "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
    indicator: "ip",
    confidence: 90,
    threatLevel: "critical",
    tags: ["botnet", "c2", "malware"],
    licence: "CC0 1.0 (public domain)",
    requiresKey: false,
    seededByDefault: true,
    verified: false,
    notes: `Curated C2 servers for Dridex, Emotet, TrickBot, QakBot and similar. Recommended blocklist: high-confidence entries only. ${ABUSECH_KEY_NOTE}`,
  },
  {
    key: "abusech-sslbl-c2",
    name: "abuse.ch SSL Blacklist (botnet C2 IPs)",
    publisher: "abuse.ch",
    type: "abusech",
    url: "https://sslbl.abuse.ch/blacklist/sslipblacklist.txt",
    indicator: "ip",
    confidence: 90,
    threatLevel: "critical",
    tags: ["botnet", "c2", "tls"],
    licence: "CC0 1.0 (public domain)",
    requiresKey: false,
    seededByDefault: true,
    verified: false,
    notes: `C2 servers identified by their TLS certificates — catches malware families that rotate domains but reuse certs. ${ABUSECH_KEY_NOTE}`,
  },

  // ── Malware distribution ───────────────────────────────────────────────────
  {
    key: "abusech-urlhaus-recent",
    name: "abuse.ch URLhaus (malware distribution URLs)",
    publisher: "abuse.ch",
    type: "abusech",
    url: "https://urlhaus.abuse.ch/downloads/csv_recent/",
    indicator: "url",
    confidence: 85,
    threatLevel: "high",
    tags: ["malware", "payload", "distribution"],
    licence: "CC0 1.0 (public domain)",
    requiresKey: false,
    seededByDefault: true,
    verified: false,
    notes: `URLs actively serving malware payloads. Multi-column CSV — the indicator is column 3, which parseAbuseCHCSV knows. ${ABUSECH_KEY_NOTE}`,
  },
  {
    key: "abusech-threatfox-recent",
    name: "abuse.ch ThreatFox (recent IOCs)",
    publisher: "abuse.ch",
    type: "csv",
    url: "https://threatfox.abuse.ch/export/csv/recent/",
    indicator: "ip",
    confidence: 85,
    threatLevel: "high",
    tags: ["malware", "c2", "community"],
    licence: "CC0 1.0 (public domain)",
    requiresKey: false,
    seededByDefault: false,
    verified: false,
    notes: `Community-submitted IOCs across families; mixed indicator kinds in one CSV, so each line is classified on its own value. ${ABUSECH_KEY_NOTE}`,
  },

  // ── Attack sources and compromised hosts ───────────────────────────────────
  {
    key: "blocklist-de-all",
    name: "Blocklist.de (reported attacker IPs)",
    publisher: "blocklist.de",
    type: "plaintext",
    url: "https://lists.blocklist.de/lists/all.txt",
    indicator: "ip",
    // Volume over precision: these are hosts reported for SSH/mail/web attacks
    // in the last 48h. Excellent for enrichment and correlation, too broad to
    // treat as proof on its own — hence a materially lower number than a C2 list.
    confidence: 60,
    threatLevel: "medium",
    tags: ["bruteforce", "scanner", "attacker"],
    licence: "Free for any use, per publisher",
    requiresKey: false,
    seededByDefault: true,
    verified: false,
    notes: "Addresses reported by fail2ban-style sensors for SSH, mail, and web attacks in the last 48 hours. High volume; treat as corroboration, not proof.",
  },
  {
    key: "cins-army",
    name: "CINS Army List (poor-reputation IPs)",
    publisher: "Sentinel IPS / CINS Score",
    type: "plaintext",
    url: "https://cinsscore.com/list/ci-badguys.txt",
    indicator: "ip",
    confidence: 70,
    threatLevel: "medium",
    tags: ["reputation", "attacker", "scanner"],
    licence: "Free for commercial and non-commercial use, per publisher",
    requiresKey: false,
    seededByDefault: true,
    verified: false,
    notes: "Addresses scored poorly across the CINS sensor network. Narrower and better-scored than a raw report list.",
  },
  {
    key: "et-compromised",
    name: "Emerging Threats compromised hosts",
    publisher: "Proofpoint Emerging Threats",
    type: "plaintext",
    url: "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
    indicator: "ip",
    confidence: 75,
    threatLevel: "high",
    tags: ["compromised", "attacker"],
    licence: "ET Open — free to use",
    requiresKey: false,
    seededByDefault: true,
    verified: false,
    notes: "Hosts observed compromised and used in attacks. Small, conservative list.",
  },
  {
    key: "spamhaus-drop",
    name: "Spamhaus DROP (hijacked networks)",
    publisher: "The Spamhaus Project",
    type: "plaintext",
    // CIDR lines with a trailing `; SBL…` reference — the plain-list parser
    // strips `;` comments, which the abuse.ch CSV parser does not.
    url: "https://www.spamhaus.org/drop/drop.txt",
    indicator: "cidr",
    confidence: 95,
    threatLevel: "critical",
    tags: ["hijacked", "bulletproof-hosting", "network"],
    licence: "Free for non-commercial use; commercial use requires a Spamhaus agreement",
    requiresKey: false,
    // NOT seeded: the licence distinguishes commercial use, and that is the
    // operator's call to make knowingly rather than a default we make for them.
    seededByDefault: false,
    verified: false,
    notes: "Networks wholly controlled by criminals or hijacked. Very high precision, CIDR ranges rather than single addresses. Check the licence against your deployment before enabling.",
  },
  {
    key: "firehol-level1",
    name: "FireHOL Level 1 (aggregated, low false positive)",
    publisher: "FireHOL",
    type: "plaintext",
    url: "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
    indicator: "cidr",
    confidence: 85,
    threatLevel: "high",
    tags: ["aggregate", "reputation", "network"],
    licence: "See upstream sources; aggregation is MIT",
    requiresKey: false,
    seededByDefault: false,
    verified: false,
    notes: "Conservative aggregation of several reputation sources, explicitly tuned for a low false-positive rate. Overlaps other feeds by design — dedup is handled at ingest.",
  },

  // ── Phishing ───────────────────────────────────────────────────────────────
  {
    key: "openphish-community",
    name: "OpenPhish community feed",
    publisher: "OpenPhish",
    type: "plaintext",
    url: "https://openphish.com/feed.txt",
    indicator: "url",
    confidence: 80,
    threatLevel: "high",
    tags: ["phishing", "credential-theft"],
    licence: "Community feed: free for non-commercial use; commercial use requires a licence",
    requiresKey: false,
    seededByDefault: false,
    verified: false,
    notes: "Live phishing URLs. Check the licence against your deployment before enabling.",
  },
  {
    key: "phishing-army",
    name: "Phishing Army blocklist (extended)",
    publisher: "Phishing Army",
    type: "plaintext",
    url: "https://phishing.army/download/phishing_army_blocklist_extended.txt",
    indicator: "domain",
    confidence: 70,
    threatLevel: "high",
    tags: ["phishing", "domain"],
    licence: "CC BY-NC-SA 4.0",
    requiresKey: false,
    seededByDefault: false,
    verified: false,
    notes: "Phishing domains aggregated from Phishtank and OpenPhish. Non-commercial licence.",
  },

  // ── Open-source intelligence ───────────────────────────────────────────────
  {
    key: "digitalside-ips",
    name: "DigitalSide Threat-Intel (malicious IPs)",
    publisher: "DigitalSide (OSINT.digitalside.it)",
    type: "plaintext",
    url: "https://osint.digitalside.it/Threat-Intel/lists/latestips.txt",
    indicator: "ip",
    confidence: 75,
    threatLevel: "high",
    tags: ["osint", "malware"],
    licence: "CC BY 4.0",
    requiresKey: false,
    seededByDefault: true,
    verified: false,
    notes: "Addresses from analysed malware samples and campaigns.",
  },
  {
    key: "digitalside-domains",
    name: "DigitalSide Threat-Intel (malicious domains)",
    publisher: "DigitalSide (OSINT.digitalside.it)",
    type: "plaintext",
    url: "https://osint.digitalside.it/Threat-Intel/lists/latestdomains.txt",
    indicator: "domain",
    confidence: 75,
    threatLevel: "high",
    tags: ["osint", "malware"],
    licence: "CC BY 4.0",
    requiresKey: false,
    seededByDefault: true,
    verified: false,
    notes: "Domains from analysed malware samples and campaigns.",
  },
  {
    key: "digitalside-urls",
    name: "DigitalSide Threat-Intel (malicious URLs)",
    publisher: "DigitalSide (OSINT.digitalside.it)",
    type: "plaintext",
    url: "https://osint.digitalside.it/Threat-Intel/lists/latesturls.txt",
    indicator: "url",
    confidence: 75,
    threatLevel: "high",
    tags: ["osint", "malware"],
    licence: "CC BY 4.0",
    requiresKey: false,
    seededByDefault: false,
    verified: false,
    notes: "URLs from analysed malware samples and campaigns.",
  },
  {
    key: "botvrij-domains",
    name: "Botvrij.eu (malicious domains)",
    publisher: "Botvrij.eu",
    type: "plaintext",
    url: "https://www.botvrij.eu/data/ioclist.domain",
    indicator: "domain",
    confidence: 75,
    threatLevel: "high",
    tags: ["osint", "misp", "malware"],
    licence: "CC BY-SA 4.0",
    requiresKey: false,
    seededByDefault: false,
    verified: false,
    notes: "Domain indicators extracted from open MISP events.",
  },

  // ── Network context (NOT a verdict on its own) ─────────────────────────────
  {
    key: "tor-exit-nodes",
    name: "Tor exit nodes",
    publisher: "The Tor Project",
    type: "plaintext",
    url: "https://check.torproject.org/torbulkexitlist",
    indicator: "ip",
    // Deliberately low, and NOT tagged as malicious. Tor use is not an attack.
    // Filed here because "this login came from a Tor exit" is real investigative
    // context; scoring it like a C2 address would manufacture incidents out of
    // privacy-conscious users.
    confidence: 40,
    threatLevel: "low",
    tags: ["anonymizer", "tor", "context"],
    licence: "CC BY 3.0 US",
    requiresKey: false,
    seededByDefault: false,
    verified: false,
    notes: "Context, not a verdict: Tor use is not an attack. Useful for policy detections (\"admin login from an anonymiser\") — deliberately low confidence and low threat level so it never alone raises an incident.",
  },

  // ── Agentic attack frameworks ────────────────────────────────────────────────
  // The indicators behind server/rules/pack15: infrastructure reported for
  // ARTEX, CyberStrikeAI, HexStrike, Hermes, Strix, PentAGI, Cairn and Agent
  // Zero. The rules match what the tooling emits; these lists carry what the
  // rules deliberately do not — addresses and names that age in weeks.
  //
  // These four are the first entries here that WERE fetched from this
  // repository's environment (the honesty note at the top predates them): each
  // URL answered 200 with a one-indicator-per-line list, and
  // tests/threat-feed-catalogue.test.ts runs the real parser over a recorded
  // copy. Not seeded by default: the publisher marks the whole set experimental.
  {
    key: "threatdefence-agentic-ipv4",
    name: "ThreatDefence agentic attack frameworks (IP addresses)",
    publisher: "ThreatDefence",
    type: "plaintext",
    url: "https://raw.githubusercontent.com/ThreatDefence/agentic-attack-detections/main/feeds/ipv4.txt",
    indicator: "ip",
    confidence: 65,
    threatLevel: "high",
    tags: ["agentic-attack", "ai-agent", "attack-framework"],
    licence: "MIT",
    requiresKey: false,
    seededByDefault: false,
    verified: true,
    notes: `Addresses reported as operator or framework infrastructure. ${AGENTIC_NOTE}`,
  },
  {
    key: "threatdefence-agentic-domains",
    name: "ThreatDefence agentic attack frameworks (domains)",
    publisher: "ThreatDefence",
    type: "plaintext",
    url: "https://raw.githubusercontent.com/ThreatDefence/agentic-attack-detections/main/feeds/domains.txt",
    indicator: "domain",
    confidence: 65,
    threatLevel: "high",
    tags: ["agentic-attack", "ai-agent", "attack-framework"],
    licence: "MIT",
    requiresKey: false,
    seededByDefault: false,
    verified: true,
    notes: `Command-and-control, payload and skimmer host names reported with these frameworks. ${AGENTIC_NOTE}`,
  },
  {
    key: "threatdefence-agentic-urls",
    name: "ThreatDefence agentic attack frameworks (URLs)",
    publisher: "ThreatDefence",
    type: "plaintext",
    url: "https://raw.githubusercontent.com/ThreatDefence/agentic-attack-detections/main/feeds/urls.txt",
    indicator: "url",
    confidence: 65,
    threatLevel: "high",
    tags: ["agentic-attack", "ai-agent", "attack-framework"],
    licence: "MIT",
    requiresKey: false,
    seededByDefault: false,
    verified: true,
    notes: `Payload and tool download URLs reported from intrusions. ${AGENTIC_NOTE}`,
  },
  {
    key: "threatdefence-agentic-sha256",
    name: "ThreatDefence agentic attack frameworks (file hashes)",
    publisher: "ThreatDefence",
    type: "plaintext",
    url: "https://raw.githubusercontent.com/ThreatDefence/agentic-attack-detections/main/feeds/sha256.txt",
    indicator: "hash_sha256",
    confidence: 65,
    threatLevel: "high",
    tags: ["agentic-attack", "ai-agent", "attack-framework"],
    licence: "MIT",
    requiresKey: false,
    seededByDefault: false,
    verified: true,
    notes: `SHA-256 hashes of implants, loaders and web shells reported from intrusions. ${AGENTIC_NOTE}`,
  },
];

/** Look up one catalogue entry by its stable key. */
export function catalogueFeed(key: string): CatalogueFeed | undefined {
  return FEED_CATALOGUE.find((f) => f.key === key);
}

/**
 * Match a registered feed back to its catalogue entry by URL, so a feed the
 * operator added by hand still gets the publisher's real attribution. Compared
 * on origin+path with a normalised trailing slash: several of these feeds are
 * documented both with and without one, and a cosmetic difference must not cost
 * an indicator its provenance.
 */
export function catalogueFeedByUrl(url: string): CatalogueFeed | undefined {
  const norm = (u: string): string => {
    try {
      const parsed = new URL(u);
      return (parsed.origin + parsed.pathname).replace(/\/+$/, "").toLowerCase();
    } catch { return String(u || "").trim().replace(/\/+$/, "").toLowerCase(); }
  };
  const target = norm(url);
  if (!target) return undefined;
  return FEED_CATALOGUE.find((f) => norm(f.url) === target);
}

/** The subset seeded into a new tenant: no key required, and broadly useful. */
export function defaultCatalogueFeeds(): CatalogueFeed[] {
  return FEED_CATALOGUE.filter((f) => f.seededByDefault);
}
