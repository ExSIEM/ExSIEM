/**
 * ExSIEM navigation catalog — the single source of truth for both the sidebar
 * and the global search palette (⌘K / Ctrl+K).
 *
 * Every routed page in the app appears here exactly once. Items the sidebar
 * does not show (profile pages, wizards, the operations home) are marked
 * `hidden` — they stay reachable through search, which is the whole point of
 * having one catalog instead of two lists that drift apart.
 *
 * Sections are organised by PERSONA, in priority order: the analyst's day job
 * first (triage → hunt & search → intel & exposure), then the Dashboard Hub,
 * then the estate sections (vulnerabilities, agent hub), then content
 * development (detection authoring), then engineering (data, then platform
 * administration), then general utility pages. A first-time user reads the
 * sidebar top-to-bottom and meets their own work first — the queue, not seven
 * dashboards — and defaultCollapsedSections() folds everyone else's sections
 * until they ask for them; the headers stay, so nothing is hidden, only quiet.
 *
 * Role fields, and why there are two of them:
 *   minRole  — minimum role needed for the item to appear in the SIDEBAR.
 *              Kept exactly as it has always been so navigation doesn't change
 *              under anyone's feet.
 *   requires — the page's actual <RoleGuard minimum="…"> . Global search uses
 *              the stricter of the two so it never offers a destination that
 *              renders "Access Restricted" on arrival.
 *
 * `keywords` are what make search find a page by its CONTENT rather than by its
 * title: "cve" finds Vulnerabilities, "syslog" finds Log Sources, "password
 * reset" finds Users. Add synonyms freely — they cost nothing at runtime.
 *
 * #StumpIndustriesLLC;)
 */
import {
  LayoutDashboard, Shield, Radio, Bell, Zap, GitBranch, Swords, UserCheck,
  Brain, Search, FolderOpen, Bot, Globe, Target, Map as MapIcon, Eye, Database,
  Network, Server, Cpu, Settings, Users, Activity, Lock, Building2,
  ClipboardList, Clock, FileCode2, Filter, Key, ClipboardCheck, CalendarClock,
  PanelTop, Share2, Plug, Paintbrush, Crosshair, Workflow, Boxes, TrendingUp,
  DollarSign, Bug, Radar, HeartPulse, UserCog, KeyRound, Fingerprint,
  ScrollText, DatabaseBackup, Layers, HardDrive, Gauge, CreditCard,
  SlidersHorizontal, ShieldHalf, Telescope, BarChart3, Waypoints, ShieldAlert,
  Route as RouteIcon, Terminal, UserSearch, FileBox, Calculator, Handshake,
  FileSearch, Bookmark, FileStack, Table2, Laptop, BellRing, BookOpen,
  LifeBuoy, DownloadCloud, Smartphone, ShieldCheck, Rocket, ListChecks, FileText, FlaskConical } from "lucide-react";
import type { Role } from "@/hooks/useRole";

export interface NavItem {
  icon: React.ElementType;
  label: string;
  href: string;
  /** Minimum role required to see this item in the sidebar. Omit = all roles. */
  minRole?: Role;
  /** The page's own RoleGuard minimum, when it has one. Used by global search. */
  requires?: Role;
  badge?: "critical";
  /** Extra terms global search matches against (synonyms, content, acronyms). */
  keywords?: string[];
  /** One-line summary shown under the title in search results. */
  description?: string;
  /** Reachable by search but not listed in the sidebar. */
  hidden?: boolean;
  /**
   * A monitoring/analytics view: a page whose primary job is showing live
   * security or operational data. Every page carrying it lives under the
   * DASHBOARD HUB sidebar section and nowhere else
   * (tests/dashboard-section-nav.test.ts).
   *
   * The sidebar is the ONE place the section's pages are listed. This flag
   * used to drive two more renderings of the same list — a tab strip across
   * every dashboard page and a gallery on the hub — so the hub showed each
   * dashboard three times. Beta testers reported exactly that; nothing may
   * re-list a section's pages again (tests/hub-buttons-appear-once.test.ts).
   */
  dashboard?: true;
  /**
   * A page about ExSIEM's own endpoint agents. The AGENT HUB section lists
   * exactly the items carrying this flag beneath the hub — and only there: the
   * hub page used to repeat them as a gallery (see `dashboard` above).
   */
  agentHub?: true;
  /** Belongs to the VULNERABILITIES section (listed by the sidebar only, like `dashboard`). */
  vulnerability?: true;
}

export interface NavSection {
  label: string;
  minRole?: Role;
  items: NavItem[];
}

export const NAV_SECTIONS: NavSection[] = [
  {
    // The analyst's queue: what lands on their desk and where they work it.
    label: "ANALYST · TRIAGE",
    items: [
      {
        // The analyst's queue (pages/triage-hub.tsx): offenses and the alerts
        // stitched into them. Both are its tabs and search-only entries below.
        icon: Shield, label: "Offenses & Alerts", href: "/queue", requires: "analyst", badge: "critical",
        description: "What to work next: offenses, and every alert inside or outside one",
        keywords: ["queue", "triage", "work next", "inbox"],
      },
      {
        icon: Shield, label: "Security Offenses", href: "/offenses", requires: "analyst", hidden: true,
        description: "Correlated offenses, triage queue and investigation",
        keywords: [
          "offense", "offence", "incident", "triage", "investigation", "severity", "critical",
          "magnitude", "autonomous investigator", "close offense", "assign", "queue",
        ],
      },
      {
        icon: Bell, label: "SIEM Alerts", href: "/siem-alerts", requires: "analyst", hidden: true,
        description: "Raw detection alerts before correlation",
        keywords: ["alert", "notification", "signal", "trigger", "fired", "detections"],
      },
      {
        icon: Workflow, label: "Response", href: "/response", requires: "analyst",
        description: "Approvals waiting for you, playbooks running now, and what automation did today",
        keywords: ["response", "approval", "approve", "soar", "run", "execution", "playbook", "automation", "containment"],
      },
      {
        icon: FolderOpen, label: "Case Management", href: "/cases", requires: "analyst",
        description: "Cases, evidence, timelines and collaboration",
        keywords: ["case", "ticket", "investigation", "evidence", "timeline", "notes", "collaborate", "assign"],
      },
      {
        icon: FileBox, label: "Artifacts", href: "/artifacts", requires: "analyst", hidden: true,
        description: "Collected files, memory captures and evidence artifacts",
        keywords: ["artifact", "evidence", "file", "memory dump", "pcap", "forensics", "collection"],
      },
      // REMOVED: an "Autonomous Investigator" entry pointed at /offenses. There is
      // no autonomous-investigator route or page module in this client, so the
      // label advertised a capability the product does not have and dropped the
      // operator on Security Offenses with no explanation of why. The real
      // AI-driven investigation surface is "AI Analyst" below; its search
      // keywords carry the terms this entry was discoverable by, so nobody loses
      // the ability to find it — they just land on a page that exists.
      {
        icon: Brain, label: "AI Analyst", href: "/ai-analyst", requires: "analyst",
        description: "Ask the AI analyst to explain or investigate activity",
        keywords: ["ai", "assistant", "copilot", "llm", "ask", "summarise", "summarize", "explain", "chat",
                   "autonomous", "auto investigation", "ai investigation", "investigator", "robot"],
      },
      {
        icon: LayoutDashboard, label: "Operations Center (Home)", href: "/", hidden: true,
        description: "The landing page you see after signing in",
        keywords: ["home", "start", "landing", "front page", "index"],
      },
    ],
  },
  {
    // Proactive analyst work: querying the data and chasing hypotheses.
    label: "ANALYST · HUNT & SEARCH",
    items: [
      {
        icon: Search, label: "Threat Hunting", href: "/threat-hunting", requires: "analyst",
        description: "Hypothesis-driven hunts across collected telemetry",
        keywords: ["hunt", "hunting", "hypothesis", "proactive", "search", "ttp"],
      },
      {
        icon: Crosshair, label: "Hunt Workbench", href: "/hunt-workbench", requires: "analyst", hidden: true,
        description: "Working surface for building and saving hunts",
        keywords: ["hunt", "workbench", "pivot", "investigate", "query builder"],
      },
      {
        icon: BookOpen, label: "Notebooks", href: "/notebooks", requires: "analyst", hidden: true,
        description: "Investigation notebooks — notes and queries in order, with what each query returned when it ran",
        keywords: ["notebook", "investigation", "notes", "write up", "case file", "jupyter", "timeline of queries"],
      },
      {
        icon: FileSearch, label: "Log Search", href: "/log-search", requires: "analyst",
        // Phase 2 of the search UX simplification: ONE search bar (exact
        // ExQL syntax, quick filters built in — never a model) with "Ask AI"
        // a distinct, clearly-labeled second choice, not a third tab in a
        // three-way switch.
        // Saved searches, the live stream and federated search are tabs of this
        // screen (pages/search-hub.tsx); their entries below are search-only.
        description: "One search bar — exact ExQL syntax (default), or ask AI in plain English; plus saved searches, the live stream and other instances",
        keywords: ["search", "logs", "events", "find", "grep", "query", "raw", "keyword", "lookup", "filter", "ai search", "natural language", "saved", "live", "tail", "federated"],
      },
      {
        // Catalogue-only: Log Search's ExQL mode links here in context ("Open
        // the full ExQL Explorer"), and ⌘K "exql" still lands here. As a fourth
        // search entry in the sidebar it made an analyst choose between four
        // ways to search before they had typed anything.
        icon: Terminal, label: "ExQL Explorer", href: "/exql", requires: "analyst", hidden: true,
        description: "Advanced ExQL console — syntax help, templates, full query power (reached from Log Search or ⌘K)",
        keywords: ["exql", "query", "sql", "search language", "console", "run query", "explorer", "terminal", "advanced"],
      },
      {
        icon: Bookmark, label: "Saved Searches", href: "/saved-searches", requires: "analyst", hidden: true,
        description: "Reusable searches you or your team have saved",
        keywords: ["saved", "bookmark", "favourite", "favorite", "recall", "stored query"],
      },
      {
        icon: Radio, label: "Live Logs", href: "/live-logs", requires: "analyst", hidden: true,
        description: "Real-time tail of incoming events",
        keywords: ["live", "tail", "stream", "realtime", "real time", "follow", "firehose"],
      },
      {
        icon: Search, label: "Federated Search", href: "/federated-search", requires: "analyst", hidden: true,
        description: "Search across connected clusters and data sources",
        keywords: ["federated", "cross cluster", "remote", "multi site", "distributed search"],
      },
      {
        // One screen for the six views an analyst pivots through (pages/investigate-hub.tsx).
        // Its tabs — entity, behavior, attack chains and paths, network flows and
        // baseline — are search-only entries below.
        icon: UserSearch, label: "Investigate", href: "/investigate", requires: "analyst",
        description: "Dig into a user, host or IP: what is known, how it is behaving, where an attack is heading, what the network shows",
        keywords: ["investigate", "pivot", "dig", "look into"],
      },
      {
        icon: UserSearch, label: "Entity Profiling", href: "/entity-profiling", requires: "analyst", hidden: true,
        description: "Everything known about a user, host or IP",
        keywords: ["entity profiling", "entity", "profile", "user", "host", "ip address", "identity", "360", "lookup", "who is"],
      },
      {
        icon: UserCheck, label: "UEBA", href: "/ueba", requires: "analyst", hidden: true,
        description: "User and entity behaviour analytics, anomaly scoring",
        keywords: ["ueba", "uba", "behaviour", "behavior", "anomaly", "insider threat", "baseline", "user risk"],
      },
      {
        icon: GitBranch, label: "Attack Chains", href: "/attack-chains", requires: "analyst", hidden: true,
        description: "Linked activity forming a multi-stage attack",
        keywords: ["attack chains", "kill chain", "chain", "sequence", "campaign", "multi stage", "lateral movement"],
      },
      {
        icon: RouteIcon, label: "Attack Path", href: "/attack-path", requires: "analyst", hidden: true,
        description: "Reachability graph from exposure to crown jewels",
        keywords: ["attack path", "graph", "blast radius", "privilege escalation", "reachability", "exposure"],
      },
      {
        icon: Network, label: "Network Flow", href: "/network-flow", requires: "analyst", hidden: true,
        description: "NetFlow / IPFIX conversations and volumes",
        keywords: ["network flow", "netflow", "flow", "ipfix", "sflow", "conversation", "bandwidth", "traffic", "packet"],
      },
      {
        icon: Activity, label: "Network Baseline", href: "/network-baseline", requires: "analyst", hidden: true,
        description: "Normal-traffic baselines and deviations",
        keywords: ["baseline", "normal", "deviation", "anomaly", "traffic profile"],
      },
    ],
  },
  {
    // Context the analyst reaches for: intel, indicators, coverage and exposure.
    label: "ANALYST · INTEL & EXPOSURE",
    items: [
      {
        icon: Globe, label: "Threat Intel", href: "/threat-intel", requires: "analyst",
        description: "Threat intelligence feeds, actors and campaigns",
        keywords: ["intel", "cti", "feed", "taxii", "stix", "misp", "actor", "campaign", "reputation"],
      },
      {
        icon: Target, label: "IOC Management", href: "/ioc-management", requires: "analyst", hidden: true,
        description: "Indicators of compromise, MISP, and the reference sets rules test against",
        keywords: ["ioc", "indicator", "hash", "md5", "sha256", "domain", "url", "ip", "blocklist", "watchlist", "reference set", "allowlist", "denylist"],
      },
      {
        icon: Shield, label: "IOC Enrichment", href: "/ioc-enrichment", requires: "analyst", hidden: true,
        description: "Enrich indicators with third-party context",
        keywords: ["enrichment", "virustotal", "abuseipdb", "whois", "geoip", "reputation", "lookup", "context"],
      },
      {
        icon: MapIcon, label: "MITRE Coverage", href: "/mitre-coverage", requires: "analyst", hidden: true,
        description: "ATT&CK technique coverage and detection gaps",
        keywords: ["mitre", "attack", "att&ck", "technique", "tactic", "t1059", "coverage", "gap", "matrix", "navigator"],
      },
      {
        icon: Eye, label: "Dark Web Monitor", href: "/dark-web-monitoring", requires: "analyst", hidden: true,
        description: "Leaked credentials and dark-web exposure",
        keywords: ["dark web", "leak", "credential", "breach data", "paste", "onion", "exposure", "stealer"],
      },
      {
        icon: Boxes, label: "Supply Chain", href: "/supply-chain", requires: "analyst", hidden: true,
        description: "Third-party and software supply-chain risk",
        keywords: ["supply chain", "sbom", "vendor", "third party", "dependency", "package", "risk"],
      },
      {
        icon: Handshake, label: "Community Intel", href: "/community-intel", requires: "analyst", hidden: true,
        description: "Shared community detections and intelligence",
        keywords: ["community", "shared", "crowdsourced", "sharing", "isac", "contribute"],
      },
      {
        icon: Lock, label: "Zero Trust", href: "/zero-trust", requires: "analyst", hidden: true,
        description: "Zero-trust posture, policy and access verification",
        keywords: ["zero trust", "ztna", "policy", "least privilege", "verify", "segmentation"],
      },
      {
        icon: Calculator, label: "Breach Calculator", href: "/breach-calculator", requires: "analyst", hidden: true,
        description: "Estimated financial impact of a breach scenario",
        keywords: ["breach", "cost", "impact", "calculator", "estimate", "financial", "damage"],
      },
      {
        icon: ClipboardCheck, label: "Risk & Compliance", href: "/compliance", minRole: "analyst", requires: "analyst",
        description: "Framework coverage and audit evidence, zero-trust posture, and what a breach would cost",
        keywords: ["compliance", "pci", "hipaa", "soc2", "iso 27001", "nist", "gdpr", "audit", "control", "framework", "evidence"],
      },
    ],
  },
  {
    // ONE dashboard section: the hub (the custom-dashboard builder) leads, and
    // EVERY `dashboard: true` page lives directly beneath it and nowhere else —
    // one section to scan instead of dashboards scattered through four topic
    // sections (which is how nobody could find anything). This section is the
    // only list of them: the tab strip and hub gallery that repeated it were
    // removed after the hub showed every dashboard button three times.
    label: "DASHBOARD HUB",
    items: [
      {
        icon: PanelTop, label: "Dashboard Hub", href: "/custom-dashboards", requires: "analyst",
        description: "Every dashboard in one place — open a built-in view or build your own, by hand or with AI",
        keywords: ["custom dashboards", "hub", "landing", "gallery", "all dashboards", "widget", "builder", "panel", "visualisation", "visualization", "chart", "layout", "board", "ai dashboard", "generate"],
      },
      {
        icon: PanelTop, label: "Dashboards", href: "/dashboards", hidden: true,
        description: "Alias of the Dashboard Hub — every dashboard in one place",
        keywords: ["hub", "landing", "gallery", "all dashboards"],
      },
      {
        icon: LayoutDashboard, label: "Dashboard", href: "/dashboard", requires: "analyst", dashboard: true, hidden: true,
        description: "Live security posture, alert volume and top offenses",
        keywords: ["overview", "home", "summary", "kpi", "widgets", "charts", "status"],
      },
      {
        icon: Radio, label: "SOC Command Center", href: "/soc-command-center", requires: "analyst", dashboard: true, hidden: true,
        description: "Single-pane operational view for the SOC floor",
        keywords: ["noc", "wall", "war room", "command", "operations center", "live"],
      },
      {
        // admin: the page's only data source, /api/security/dashboard-summary,
        // is requireAdmin (it aggregates the tenant's audit + session data the
        // sibling endpoints already 403 a viewer on). Listed as analyst, it was
        // a sidebar entry that opened to a full-page "Failed to load".
        icon: ShieldHalf, label: "Security Dashboard", href: "/security-dashboard", requires: "admin", dashboard: true, hidden: true,
        description: "Security telemetry, detections and coverage at a glance",
        keywords: ["security", "posture", "monitoring", "overview", "threat level"],
      },
      {
        icon: TrendingUp, label: "Executive & Metrics", href: "/executive-dashboard", requires: "analyst", dashboard: true,
        description: "For the people the SOC reports to: the executive summary, analyst metrics and return on the platform",
        keywords: ["executive dashboard", "executive", "board", "ciso", "management", "kpi", "risk score", "trend", "briefing"],
      },
      {
        icon: DollarSign, label: "ROI Dashboard", href: "/roi-dashboard", requires: "analyst", dashboard: true, hidden: true,
        description: "Cost savings and analyst hours recovered",
        keywords: ["roi", "cost", "savings", "value", "budget", "hours saved", "efficiency"],
      },
      {
        icon: SlidersHorizontal, label: "Operations", href: "/operations", requires: "analyst", dashboard: true,
        description: "Is the platform healthy: pipeline, telemetry, fleet and backups",
        keywords: ["ops", "workload", "shift", "queue", "throughput"],
      },
      {
        icon: BarChart3, label: "SOC Metrics", href: "/soc-metrics", requires: "analyst", dashboard: true, hidden: true,
        description: "MTTD, MTTR, analyst performance and SLA attainment",
        keywords: ["mttd", "mttr", "kpi", "sla", "performance", "statistics", "metrics", "measure"],
      },
      {
        icon: Telescope, label: "Observability", href: "/observability", requires: "admin", dashboard: true, hidden: true,
        description: "Pipeline metrics, traces and platform internals",
        keywords: ["metrics", "traces", "prometheus", "grafana", "latency", "throughput", "telemetry", "opentelemetry", "otel"],
      },
      // superadmin, not admin: every /api/fleet/* endpoint is behind
      // requireRole("superadmin") (server/fleetRoutes.ts). Ungated, this item
      // showed to every role down to viewer, and the page then fired four
      // requests that all 403'd — overview, alerts, eps-trend, storage — and
      // rendered an empty dashboard with no error and no explanation.
      {
        icon: Radar, label: "Fleet", href: "/fleet-dashboard", minRole: "superadmin", requires: "superadmin", dashboard: true, hidden: true,
        description: "Fleet-wide agent overview, EPS and storage",
        keywords: ["fleet", "overview", "eps", "estate", "all agents"],
      },
      {
        icon: DatabaseBackup, label: "Backup", href: "/backup-dashboard", minRole: "admin", requires: "admin", dashboard: true, hidden: true,
        description: "Backups, restores and their schedule",
        keywords: ["backup", "restore", "snapshot", "recovery", "dump", "disaster recovery"],
      },
    ],
  },
  {
    // Vulnerability detection is its own module in every product an operator
    // has used before (Wazuh calls it exactly that), and for a reason: the
    // findings table answers "what is wrong with this host", while the
    // questions people actually open the module for — which CVE is everywhere,
    // which package to patch first, is it getting better — are estate-wide and
    // live on the overview. It led nowhere while it was a single item filed
    // under the agents section.
    label: "VULNERABILITIES",
    items: [
      {
        icon: ShieldAlert, label: "Vulnerability Overview", href: "/vulnerability-overview", requires: "analyst", hidden: true,
        description: "Estate-wide exposure: most widespread CVEs, most exposed packages, worst hosts, and the trend",
        keywords: ["vulnerability overview", "vulnerability dashboard", "cve dashboard", "exposure", "most widespread",
          "top cves", "patch priority", "vulnerability detection", "wazuh", "trend", "fixable"],
      },
      {
        icon: ListChecks, label: "Vulnerabilities", href: "/vulnerabilities", requires: "analyst", vulnerability: true,
        description: "Every finding: CVE, package, host, severity and remediation state",
        keywords: ["vulnerability", "cve", "patch", "cvss", "scan", "remediation", "exposure", "nessus", "qualys", "findings"],
      },
    ],
  },
  {
    // ONE agent section, like the dashboards: the Agent Hub (every enrolled
    // agent with its connection, inventory coverage and vulnerability posture,
    // live) leads, and every page about ExSIEM's OWN endpoint agents lives
    // beneath it — enrolment, groups, identity, live query, health, the rules
    // the agents evaluate. Each carries `agentHub: true`, and this section is
    // the only list of them (the hub page no longer repeats it). Third-party EDR,
    // deception decoys and server-side file tailing are not agents and stay in
    // their own sections; the findings table is about the ESTATE rather than
    // about the agents, and leads the VULNERABILITIES section above.
    label: "AGENT HUB",
    items: [
      {
        icon: Laptop, label: "Agent Hub", href: "/agent-hub", requires: "analyst",
        description: "Every agent with its connection, inventory coverage and vulnerability posture — live",
        keywords: ["agent hub", "hub", "agents overview", "fleet overview", "vulnerability status", "per agent", "endpoint posture", "inventory coverage", "cve per host", "which hosts are vulnerable", "wazuh"],
      },
      {
        icon: Laptop, label: "Agents", href: "/agents", requires: "admin", agentHub: true, hidden: true,
        description: "Deployed endpoint agents and their status",
        keywords: ["agent", "endpoint", "install", "deploy", "enrol", "enroll", "offline", "heartbeat", "version"],
      },
      {
        icon: Layers, label: "Agent Groups", href: "/agent-groups", minRole: "admin", requires: "admin", agentHub: true, hidden: true,
        description: "Group agents for policy and rollout targeting",
        keywords: ["group", "policy", "targeting", "rollout", "tag", "fleet group"],
      },
      {
        icon: Fingerprint, label: "Agent Identity", href: "/agent-identity", minRole: "analyst", requires: "analyst", agentHub: true, hidden: true,
        description: "Agent enrolment identity, certificates and trust",
        keywords: ["agent", "identity", "certificate", "mtls", "enrolment", "enrollment", "trust", "fingerprint"],
      },
      {
        icon: Search, label: "Fleet Query", href: "/fleet-query", minRole: "admin", requires: "admin", agentHub: true, hidden: true,
        description: "Run a live query across the whole agent fleet",
        keywords: ["fleet query", "osquery", "live query", "ask agents", "remote query"],
      },
      {
        icon: HeartPulse, label: "Fleet Health", href: "/fleet-health", minRole: "admin", requires: "admin", agentHub: true, hidden: true,
        description: "Agent connectivity, lag and resource health",
        keywords: ["health", "connectivity", "offline agents", "lag", "cpu", "memory", "status"],
      },
      {
        icon: Crosshair, label: "Agent Detection Rules", href: "/agent-detection-rules", minRole: "content_developer", requires: "content_developer", agentHub: true, hidden: true,
        description: "Detections that run on the endpoint itself",
        keywords: ["endpoint rule", "local detection", "agent rule", "edr rule", "on host"],
      },
    ],
  },
  {
    // Detection authoring and tuning: the content developer's workshop.
    label: "CONTENT DEVELOPMENT",
    items: [
      {
        // One screen for everything that decides what becomes an alert
        // (pages/detections-hub.tsx). The rule pages below are its tabs and are
        // search-only here, so "sigma" or "suppression" still lands on the tab.
        icon: Zap, label: "Detections", href: "/detections", requires: "analyst",
        description: "Live rules, suppression, ATT&CK coverage, drafts, Sigma, endpoint scan rules and rule feeds",
        keywords: ["detection", "rule", "correlation", "suppression", "sigma", "threshold", "tuning", "false positive", "create rule"],
      },
      {
        icon: Zap, label: "Correlation Rules", href: "/correlation-rules", requires: "content_developer", hidden: true,
        description: "Multi-event correlation logic that creates offenses",
        keywords: ["correlation", "rule", "logic", "threshold", "sequence", "create rule", "detection logic"],
      },
      {
        // Beside the rules that consume them: a reference set is how a rule is
        // tuned without being edited (in_referenceset / not_in_referenceset).
        // Managed inside IOC Management (its Reference Sets tab); search-only here.
        icon: ListChecks, label: "Reference Sets", href: "/reference-sets", requires: "analyst", hidden: true,
        description: "Named value lists that rules and ExQL test membership against — a tab of IOC Management",
        keywords: ["reference set", "referenceset", "in_referenceset", "allowlist", "denylist", "watchlist", "whitelist", "blacklist", "known good", "vip", "tuning", "list"],
      },
      {
        // No engine evaluates detection_rules against events (server/routes.ts,
        // seedDefaultDetectionRules); the pipeline compiles correlation_rules.
        // The description says so, as the page's banner does.
        icon: ShieldAlert, label: "Detection Rules", href: "/detection-rules", requires: "content_developer", hidden: true,
        description: "Drafts and templates — not evaluated by the pipeline; open one in the rule builder (Correlation Rules) to make it live",
        keywords: ["detection", "rule", "signature", "template", "draft", "sample rule"],
      },
      {
        icon: FileCode2, label: "Sigma Rules", href: "/sigma-rules", minRole: "content_developer", requires: "content_developer", hidden: true,
        description: "Import, convert and manage Sigma detection rules",
        keywords: ["sigma", "yaml", "rule import", "community rules", "convert", "detection as code"],
      },
      {
        icon: Filter, label: "Suppression Rules", href: "/suppression-rules", minRole: "analyst", requires: "analyst", hidden: true,
        description: "Suppress known-benign noise without losing the data",
        keywords: ["suppress", "mute", "false positive", "exclude", "noise", "allowlist", "whitelist", "tuning"],
      },
      {
        icon: Fingerprint, label: "Threat-Scan Rules", href: "/threat-rules", minRole: "content_developer", requires: "content_developer", hidden: true,
        description: "Rules the endpoint threat scanner applies",
        keywords: ["yara", "scan", "threat rule", "endpoint scan", "malware rule", "signature"],
      },
      {
        icon: Filter, label: "Log Pipeline", href: "/log-pipeline-rules", minRole: "content_developer", requires: "content_developer",
        description: "Parse, enrich, route and drop events in flight",
        keywords: ["pipeline", "parse", "transform", "route", "drop", "enrich", "normalise", "normalize", "regex", "grok"],
      },
      {
        icon: Workflow, label: "SOAR Playbooks", href: "/soar-playbooks", minRole: "content_developer", requires: "content_developer",
        description: "Automated response playbooks and their runs",
        keywords: ["soar", "playbook", "automation", "response", "workflow", "orchestration", "action", "runbook"],
      },
      {
        icon: Swords, label: "Purple Team", href: "/purple-team", requires: "analyst",
        description: "Adversary emulation and detection validation",
        keywords: ["purple", "red team", "blue team", "atomic", "emulation", "simulation", "caldera", "validation"],
      },
      {
        icon: BookOpen, label: "Detection Content", href: "/detection-content", minRole: "admin", hidden: true,
        description: "Bundled detection content packs and updates",
        keywords: ["content", "pack", "bundle", "rules update", "library", "catalog"],
      },
    ],
  },
  {
    // Getting data in and keeping the estate observed: sources, fields,
    // assets, network shape, third-party EDR, decoys and file tailing. The
    // endpoint agents themselves live under AGENT HUB.
    label: "ENGINEERING · DATA",
    items: [
      {
        icon: Database, label: "Log Sources", href: "/log-sources", requires: "analyst",
        description: "Connected sources, collectors and their health",
        keywords: [
          "log source", "syslog", "collector", "connector", "ingest", "feed", "onboard source",
          "windows event", "firewall", "cloudtrail", "o365", "add source", "parser", "bindplane",
        ],
      },
      {
        icon: FlaskConical, label: "Log Simulator", href: "/log-simulator", minRole: "admin", requires: "admin", hidden: true,
        description: "Send synthetic logs through the real pipeline — live, or days of history",
        keywords: ["test", "test logs", "simulate", "simulator", "generate logs", "synthetic", "fake logs", "demo", "backfill", "soak", "generate_seclogs"],
      },
      {
        icon: FileStack, label: "Log Management", href: "/log-management", requires: "admin",
        description: "Indexes, archives and log lifecycle",
        keywords: ["index", "archive", "lifecycle", "rollover", "storage", "cold", "hot", "prune"],
      },
      {
        icon: Table2, label: "Data Fields", href: "/data-fields", requires: "admin",
        description: "Normalised field catalog and mappings",
        keywords: ["field", "schema", "mapping", "normalisation", "normalization", "ecs", "taxonomy", "column"],
      },
      {
        icon: Server, label: "Assets & Network", href: "/assets", requires: "analyst",
        description: "What is on the network, how critical it is, and how the network is laid out",
        keywords: ["assets", "asset", "inventory", "host", "server", "endpoint", "device", "cmdb", "machine", "criticality"],
      },
      {
        icon: Waypoints, label: "Network Hierarchy", href: "/network-hierarchy", requires: "admin", hidden: true,
        description: "Network zones, subnets and trust boundaries",
        keywords: ["network", "subnet", "cidr", "zone", "segment", "topology", "vlan", "hierarchy"],
      },
      {
        icon: Bug, label: "Deception", href: "/deception", requires: "admin",
        description: "Honeypots, honeytokens and decoy assets",
        keywords: ["honeypot", "honeytoken", "decoy", "canary", "trap", "deception"],
      },
      {
        icon: Plug, label: "EDR Integrations", href: "/edr-integrations", minRole: "admin", requires: "admin",
        description: "CrowdStrike, Defender, SentinelOne and friends",
        keywords: ["edr", "xdr", "crowdstrike", "defender", "sentinelone", "carbon black", "integration", "connect"],
      },
      {
        icon: FileText, label: "File Watch", href: "/file-watch-sources", minRole: "admin", requires: "admin",
        description: "Tail log files on this host — nginx, app logs, drop directories",
        keywords: ["file", "tail", "file watch", "log file", "nginx", "access log", "rotation", "glob"],
      },
    ],
  },
  {
    // Running the platform itself: identity, tenancy, AI, storage, billing.
    // Gated per item (nearly everything here is admin+), so the whole section
    // simply disappears for roles that can open none of it.
    label: "ENGINEERING · PLATFORM",
    items: [
      {
        icon: Activity, label: "System", href: "/system-health", minRole: "admin", requires: "admin",
        description: "Services, queues, database and resource health",
        keywords: ["health", "status", "cpu", "memory", "disk", "queue", "clickhouse", "postgres", "uptime", "service"],
      },
      {
        icon: DownloadCloud, label: "Update Center", href: "/update-center", minRole: "admin", requires: "admin", hidden: true,
        description: "Platform version, available updates and changelog",
        // "patch release", not bare "patch": someone typing "patch" is almost
        // always thinking about vulnerability remediation, not a platform build.
        keywords: ["update", "upgrade", "version", "release", "patch release", "changelog", "download"],
      },
      {
        icon: Lock, label: "Certificates", href: "/certificates", minRole: "superadmin", requires: "superadmin", hidden: true,
        description: "HTTPS certificate, internal CA, and signing the Windows agent installers",
        keywords: ["certificate", "tls", "ssl", "https", "csr", "code signing", "authenticode", "pfx", "msi signing", "ca"],
      },
      {
        icon: BellRing, label: "Notifications & Integrations", href: "/notifications", requires: "admin",
        description: "Where alerts go: email, Slack, webhooks, push",
        keywords: ["notification", "email", "slack", "teams", "webhook", "pagerduty", "push", "smtp", "alerting channel"],
      },
      {
        icon: CalendarClock, label: "Scheduled Reports", href: "/scheduled-reports", minRole: "admin", requires: "admin", hidden: true,
        description: "Recurring reports and their delivery schedule",
        keywords: ["report", "schedule", "cron", "email report", "pdf", "recurring", "digest", "export"],
      },
      {
        // One screen for who can sign in and what they may do. Roles and the
        // audit log are tabs of it; their entries below are search-only, so
        // "roles" or "audit" still finds them and lands on the right tab.
        icon: Users, label: "User Management", href: "/users", minRole: "admin", requires: "admin",
        description: "Users, roles, two-factor, sessions and the audit log",
        keywords: ["user", "account", "invite", "password", "reset", "disable user", "people", "member", "login", "role", "permission", "mfa", "two-factor", "session", "audit"],
      },
      {
        icon: UserCog, label: "Roles", href: "/roles", minRole: "admin", requires: "admin", hidden: true,
        description: "Roles, permissions and what each can do — a tab of User Management",
        keywords: ["role", "permission", "rbac", "access control", "privilege", "grant", "analyst", "admin"],
      },
      {
        // How people and programs get in (pages/access-hub.tsx). Its tabs — SSO,
        // API keys, IP access rules — are search-only entries below.
        icon: KeyRound, label: "Sign-in & Access", href: "/access", requires: "analyst",
        description: "Single sign-on, API keys and which addresses may connect",
        keywords: ["sign in", "access", "who can connect"],
      },
      {
        icon: Key, label: "Single sign-on (SSO)", href: "/sso-config", minRole: "admin", requires: "admin", hidden: true,
        description: "SAML, OIDC and directory integration",
        keywords: ["sso", "saml", "oidc", "oauth", "ldap", "active directory", "okta", "azure ad", "entra", "login", "identity provider"],
      },
      {
        icon: KeyRound, label: "API Keys", href: "/api-keys", minRole: "analyst", requires: "analyst", hidden: true,
        description: "Issue and revoke API keys and their scopes",
        keywords: ["api key", "token", "secret", "credential", "scope", "revoke", "rotate", "service account"],
      },
      {
        icon: Fingerprint, label: "IP Access Rules", href: "/ip-access-rules", minRole: "admin", requires: "admin", hidden: true,
        description: "Allow or block console access by source IP",
        keywords: ["ip", "allowlist", "whitelist", "blocklist", "firewall", "access rule", "cidr", "restrict", "geo block"],
      },
      {
        icon: ScrollText, label: "Security Audit Logs", href: "/security-audit-logs", minRole: "admin", requires: "admin", hidden: true,
        description: "Who did what in ExSIEM itself — the Audit tab of User Management",
        keywords: ["audit", "activity", "trail", "who did", "login history", "change log", "accountability"],
      },
      {
        icon: Building2, label: "Tenants", href: "/tenants", minRole: "admin", requires: "admin",
        description: "Multi-tenant organisations and their scoping",
        keywords: ["tenant", "organisation", "organization", "customer", "msp", "multi tenant", "workspace"],
      },
      {
        icon: Network, label: "Tenant Overview", href: "/tenants/overview", minRole: "admin", requires: "admin", hidden: true,
        description: "Parent tenants and their children, as a graph and a table",
        keywords: ["tenant hierarchy", "parent tenant", "child tenant", "mssp", "estate", "propagation", "aggregation", "flight control", "cid", "tree"],
      },
      {
        // Models, task assignments and the harness (pages/ai-hub.tsx); the tabs
        // are search-only entries below.
        icon: Brain, label: "AI", href: "/ai-settings", requires: "content_developer",
        description: "Which models ExSIEM may use, which task uses which, and the test harness",
        keywords: ["ai settings", "artificial intelligence"],
      },
      {
        icon: Bot, label: "AI Models", href: "/ai-models", minRole: "admin", requires: "admin", hidden: true,
        description: "Model providers, endpoints and routing",
        keywords: ["ai", "model", "llm", "provider", "ollama", "openai", "anthropic", "endpoint", "gpu", "inference"],
      },
      {
        icon: ClipboardList, label: "AI Tasks", href: "/ai-task-assignments", minRole: "admin", requires: "admin", hidden: true,
        description: "Which model handles which AI task",
        keywords: ["ai task", "assignment", "routing", "model mapping", "triage model"],
      },
      {
        icon: Cpu, label: "AI Harness", href: "/ai-harness", minRole: "content_developer", requires: "content_developer", hidden: true,
        description: "Benchmark and profile AI performance",
        keywords: ["harness", "benchmark", "profiling", "evaluation", "latency", "tokens", "throughput"],
      },
      {
        icon: Clock, label: "Storage & Retention", href: "/retention-settings", minRole: "admin", requires: "admin",
        description: "How long each class of data is kept",
        keywords: ["retention", "ttl", "expiry", "delete after", "days", "archive", "policy", "storage duration"],
      },
      {
        icon: HardDrive, label: "Storage Settings", href: "/storage-settings", minRole: "admin", requires: "admin", hidden: true,
        description: "Where data lives: disks, buckets and tiers",
        keywords: ["storage", "s3", "bucket", "disk", "volume", "capacity", "tier", "object store", "minio"],
      },
      {
        icon: Layers, label: "Cluster Management", href: "/cluster-management", minRole: "admin", requires: "admin", hidden: true,
        description: "Nodes, shards and cluster topology",
        keywords: ["cluster", "node", "shard", "replica", "scale", "topology", "ha", "failover"],
      },
      {
        icon: Gauge, label: "SLA Config", href: "/sla-config", minRole: "admin", requires: "admin", hidden: true,
        description: "Response and resolution targets by severity",
        keywords: ["sla", "target", "deadline", "escalation", "response time", "breach", "priority"],
      },
      {
        icon: CreditCard, label: "Billing", href: "/billing", minRole: "admin", requires: "admin", hidden: true,
        description: "Usage, invoices and plan",
        keywords: ["billing", "invoice", "payment", "plan", "usage", "subscription", "cost"],
      },
      {
        icon: Paintbrush, label: "Branding", href: "/branding", minRole: "admin", requires: "admin", hidden: true,
        description: "Your logo, name and colours, co-branded with ExSIEM",
        keywords: ["branding", "logo", "colour", "color", "theme", "white label", "co-branding", "custom css", "company name"],
      },
      {
        icon: Share2, label: "Data Export", href: "/data-export", minRole: "admin", requires: "admin", hidden: true,
        description: "Bulk export of events and findings",
        keywords: ["export", "download", "csv", "json", "bulk", "extract", "siem export"],
      },
      {
        icon: Settings, label: "Settings", href: "/integrations", minRole: "admin", requires: "admin", hidden: true,
        description: "Platform settings and third-party integrations",
        keywords: ["settings", "configuration", "config", "preferences", "integration", "connect", "options"],
      },
      // Not an activation screen — it answers "does anyone hold support access
      // to this deployment right now, and until when", and is where that access
      // is withdrawn. A security-status page has to be findable.
      {
        icon: ShieldCheck, label: "Support Access", href: "/license", minRole: "admin", hidden: true,
        description: "Who holds support access to this deployment, and until when",
        keywords: ["license", "licence", "support access", "key", "activation", "grant", "revoke", "entitlement", "agpl", "agplv3"],
      },
    ],
  },
  {
    // Utility pages for everyone: docs, help, the mobile companion, and the
    // hidden self-service destinations (profile MFA, onboarding, mobile views).
    label: "GENERAL",
    items: [
      {
        // Where to look things up (pages/help-hub.tsx). Support and the API reference
        // are its tabs and search-only entries below.
        icon: LifeBuoy, label: "Help & Support", href: "/help",
        description: "How to get help, and the API reference",
        keywords: ["help", "how do i", "documentation", "docs"],
      },
      {
        icon: BookOpen, label: "API Docs", href: "/api-documentation", requires: "analyst", hidden: true,
        description: "REST API reference and examples",
        keywords: ["api", "rest", "documentation", "docs", "endpoint", "swagger", "openapi", "curl", "reference"],
      },
      {
        icon: Smartphone, label: "Mobile App", href: "/mobile-app",
        description: "The ExSIEM mobile companion app",
        keywords: ["mobile", "phone", "ios", "android", "app"],
      },
      {
        icon: LifeBuoy, label: "Support", href: "/support", hidden: true,
        description: "Diagnostics, logs bundle and how to get help",
        keywords: ["support", "help", "ticket", "contact", "diagnostic", "bundle", "troubleshoot"],
      },
      {
        icon: ShieldCheck, label: "Two-Factor Auth", href: "/mfa-setup", hidden: true,
        description: "Set up MFA on your own account",
        keywords: ["mfa", "2fa", "two factor", "totp", "authenticator", "otp", "my account", "profile", "security key"],
      },
      {
        // Reached by the tenant MFA gate, never by browsing: an enrolled user
        // whose session has not yet proven the factor is sent here to enter a
        // code (H-01 step-up). Hidden like /mfa-setup, catalogued so the search
        // index knows every routed page.
        icon: ShieldCheck, label: "Verify Two-Factor", href: "/mfa-setup/step-up", hidden: true,
        description: "Enter an authenticator code for this session",
        keywords: ["mfa", "2fa", "step up", "verify", "code", "authenticator"],
      },
      {
        icon: Rocket, label: "Onboarding Wizard", href: "/onboarding", hidden: true,
        description: "First-run setup: sources, agents and users",
        keywords: ["onboarding", "setup", "wizard", "getting started", "first run", "install", "quickstart"],
      },
      {
        icon: Smartphone, label: "Mobile Dashboard", href: "/mobile", hidden: true, requires: "analyst",
        description: "Compact dashboard tuned for phones",
        keywords: ["mobile", "phone", "small screen", "compact"],
      },
      {
        icon: DownloadCloud, label: "Mobile Install", href: "/mobile-install", hidden: true,
        description: "Install the mobile app on a device",
        keywords: ["mobile install", "pwa", "qr", "provision", "device setup"],
      },
    ],
  },
];

/** Every catalog item, flattened, with its section label attached. */
export interface CatalogEntry extends NavItem {
  section: string;
  /** Strictest role that actually lets the user use the page. */
  effectiveRole?: Role;
}

const ROLE_RANK: Record<Role, number> = {
  viewer: 0, analyst: 1, content_developer: 2, admin: 3, superadmin: 4,
};

function stricter(a?: Role, b?: Role): Role | undefined {
  if (!a) return b;
  if (!b) return a;
  return ROLE_RANK[a] >= ROLE_RANK[b] ? a : b;
}

/**
 * The role a user actually needs to *use* this destination: the strictest of the
 * section's gate, the item's own sidebar gate, and the page's RoleGuard.
 *
 * Both the sidebar and global search gate on this, so neither can advertise a
 * page that answers with "Access Restricted".
 */
export function effectiveMinRole(item: NavItem, section?: NavSection): Role | undefined {
  return stricter(stricter(item.minRole, item.requires), section?.minRole);
}

/**
 * Which sections open FOLDED for a user who has never touched the sidebar.
 *
 * Measured before this existed: an analyst's sidebar listed 48 destinations in
 * ten sections, seven of them dashboards stacked above the offense queue. The
 * headers already collapse and remember themselves per browser — but the
 * default was "everything open", so the first shift started with a taxonomy.
 *
 * The rule is by role, and it folds — never hides. Every section header stays
 * on screen, one click from open, and a folded section that holds the current
 * page still highlights (AppShell). A stored preference always wins over this.
 *
 *   viewer / analyst     → only ANALYST · TRIAGE and ANALYST · HUNT & SEARCH open
 *   content_developer    → those, plus CONTENT DEVELOPMENT
 *   admin / superadmin   → nothing folded; their work spans the whole menu
 */
export const CORE_SECTIONS_BY_ROLE: Record<Role, readonly string[]> = {
  viewer: ["ANALYST · TRIAGE", "ANALYST · HUNT & SEARCH"],
  analyst: ["ANALYST · TRIAGE", "ANALYST · HUNT & SEARCH"],
  content_developer: ["ANALYST · TRIAGE", "ANALYST · HUNT & SEARCH", "CONTENT DEVELOPMENT"],
  admin: [],
  superadmin: [],
};

export function defaultCollapsedSections(role: Role | undefined): Record<string, boolean> {
  const core = CORE_SECTIONS_BY_ROLE[role ?? "viewer"] ?? CORE_SECTIONS_BY_ROLE.viewer;
  // Admins get an open menu: an empty core list means "fold nothing", not
  // "fold everything".
  if (core.length === 0) return {};
  const folded: Record<string, boolean> = {};
  for (const s of NAV_SECTIONS) if (!core.includes(s.label)) folded[s.label] = true;
  return folded;
}

/**
 * Flattened catalog, deduplicated by href. When two nav entries point at the
 * same page (e.g. "Autonomous Investigator" → /offenses) the first one wins and
 * the duplicate's label and keywords are folded in as extra search terms, so the
 * alias still finds the page without producing a second identical result.
 */
export const CATALOG: CatalogEntry[] = (() => {
  const byHref = new Map<string, CatalogEntry>();
  for (const section of NAV_SECTIONS) {
    for (const item of section.items) {
      const existing = byHref.get(item.href);
      if (existing) {
        existing.keywords = [
          ...(existing.keywords ?? []),
          item.label.toLowerCase(),
          ...(item.keywords ?? []),
        ];
        continue;
      }
      byHref.set(item.href, {
        ...item,
        section: section.label,
        effectiveRole: effectiveMinRole(item, section),
      });
    }
  }
  return Array.from(byHref.values());
})();

// No DASHBOARD_TABS / DASHBOARD_CATALOG / AGENT_HUB_CATALOG /
// VULNERABILITY_CATALOG here any more. Each fed a second or third rendering of
// a sidebar section's pages — a tab strip on every dashboard, a gallery on the
// Dashboard Hub, the Agent Hub and the Vulnerability Overview — so on the
// Dashboard Hub every dashboard button appeared three times and on the Agent
// Hub every agent page twice. The sidebar (AppShell) lists a section's pages;
// tests/hub-buttons-appear-once.test.ts renders the hubs and counts.

/**
 * Acronyms the console writes a particular way, learned from the nav's own
 * item labels: any word one of them spells with a capital after its first
 * letter — AI, SIEM, SOAR, ExQL, UEBA, MITRE, IOC, EDR, SSO, SLA, API, IP,
 * LDAP, ROI, SOC.
 *
 * Learned rather than listed because a hand-kept list is a list that goes
 * stale: add a page called "NDR Overview" to NAV_SECTIONS and `/ndr-overview`
 * starts rendering correctly with no second edit. SECTION labels are excluded
 * on purpose — they are shouted ("DATA ENGINEERING", "AGENT HUB"), so learning
 * from them would teach that "dashboard" is an acronym and turn
 * "Security Dashboard" into "Security DASHBOARD".
 */
const NAV_ACRONYMS: ReadonlyMap<string, string> = (() => {
  const m = new Map<string, string>();
  const learn = (label: string) => {
    for (const w of label.split(/[^A-Za-z0-9&]+/)) {
      if (w.length > 1 && /[A-Z]/.test(w.slice(1))) m.set(w.toLowerCase(), w);
    }
  };
  for (const section of NAV_SECTIONS) for (const item of section.items) learn(item.label);
  // The few the nav cannot teach because no page is named after them, but a
  // ROUTE is. Kept short deliberately; anything that gains a nav label should
  // be deleted from here rather than maintained in two places.
  for (const extra of ["MFA", "OTLP", "MSSP", "SCIM", "DNS", "MISP", "XDR", "NDR", "FIM", "OCSF", "TLS", "CSV", "PDF", "URL", "VPN", "HTTP"]) {
    if (!m.has(extra.toLowerCase())) m.set(extra.toLowerCase(), extra);
  }
  return m;
})();

/**
 * A route path as a page title: `/ai-task-assignments` → "AI Task Assignments".
 *
 * The app shell used to build this header with
 * `location.replace(/\b\w/g, c => c.toUpperCase())`, which capitalises the
 * first letter of every word and nothing else. So the console's own acronyms
 * came out as words — "Ai Task Assignments", "Exql", "Ueba", "Soar Playbooks",
 * "Siem Alerts", "Mitre Coverage" — on 38 routes, while each page's own header
 * spelled them correctly one line further down.
 *
 * Only the FIRST path segment is read: `/cases/9f3c…` is the Cases page, not
 * "Cases/9f3c…".
 */
/**
 * The sidebar entry an address belongs to: its own, or — for an address that is
 * a tab of a combined screen — that screen's entry, so the sidebar still shows
 * where you are on /sigma-rules or /roles.
 */
const TAB_HOME: Record<string, string> = {
  roles: "/users", "security-audit-logs": "/users",
  "reference-sets": "/threat-intel",
  "saved-searches": "/log-search", "live-logs": "/log-search", "federated-search": "/log-search",
  "correlation-rules": "/detections", "detection-rules": "/detections", "sigma-rules": "/detections",
  "suppression-rules": "/detections", "threat-rules": "/detections", "detection-content": "/detections",
  "agent-detection-rules": "/agent-hub",
  "agent-groups": "/agent-hub",
  "agent-identity": "/agent-hub",
  "agents": "/agent-hub",
  "ai-harness": "/ai-settings",
  "ai-models": "/ai-settings",
  "ai-task-assignments": "/ai-settings",
  "api-keys": "/access",
  "api-documentation": "/help", "support": "/help",
  "artifacts": "/cases",
  "attack-chains": "/investigate", "attack-path": "/investigate", "entity-profiling": "/investigate",
  "backup-dashboard": "/operations",
  "billing": "/tenants",
  "branding": "/tenants",
  "cluster-management": "/retention-settings",
  "breach-calculator": "/compliance",
  "community-intel": "/threat-intel",
  "dark-web-monitoring": "/threat-intel", "supply-chain": "/threat-intel",
  "dashboard": "/custom-dashboards", "dashboards": "/custom-dashboards", "soc-command-center": "/custom-dashboards", "security-dashboard": "/custom-dashboards",
  "data-export": "/retention-settings",
  "fleet-dashboard": "/operations", "observability": "/operations",
  "fleet-health": "/agent-hub",
  "fleet-query": "/agent-hub",
  "hunt-workbench": "/threat-hunting", notebooks: "/threat-hunting",
  "integrations": "/notifications",
  "ioc-enrichment": "/threat-intel",
  "ioc-management": "/threat-intel",
  "ip-access-rules": "/access",
  "mitre-coverage": "/detections",
  "network-baseline": "/investigate", "network-flow": "/investigate", "network-hierarchy": "/assets",
  "license": "/system-health",
  "roi-dashboard": "/executive-dashboard", "soc-metrics": "/executive-dashboard",
  "scheduled-reports": "/notifications",
  "siem-alerts": "/queue", "offenses": "/queue",
  "sla-config": "/tenants",
  "sso-config": "/access",
  "storage-settings": "/retention-settings",
  "ueba": "/investigate",
  "update-center": "/system-health",
  "certificates": "/system-health",
  "vulnerability-overview": "/vulnerabilities",
  "zero-trust": "/compliance",
};
export function navHomeFor(path: string): string {
  const pathname = path.split(/[?#]/)[0];
  const first = pathname.replace(/^\/+/, "").split("/")[0];
  return TAB_HOME[first] ?? pathname;
}

export function titleCaseRoute(path: string): string {
  const head = path.replace(/^\/+/, "").split("/")[0];
  if (!head) return "Operations Center";
  return head
    .split("-")
    .filter(Boolean)
    .map((w) => NAV_ACRONYMS.get(w.toLowerCase()) ?? w.charAt(0).toUpperCase() + w.slice(1))
    .join(" ");
}
