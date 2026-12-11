/**
 * The built-in natural-language → ExQL translator.
 *
 * This is what a plain-English search runs through whenever a model is NOT
 * consulted: no model configured, the tenant over budget, the model's answer
 * rejected by the validator, the analyst's own choice of the exact "Search"
 * tab, or a superadmin's cross-tenant sweep. It is also the fallback the
 * page tells the analyst about. So its answers have to be defensible on
 * their own, not "good enough until the model is set up".
 *
 * WHY IT LIVES HERE. It used to be a private function inside
 * server/routes.ts, which meant the only way to exercise it was to boot the
 * whole server, and so nobody did. Run over the Log Search page's own twelve
 * sample questions (2026-10-08) it handed NINE of them to the engine
 * verbatim — "Search for SQL injection and web application attacks" became
 * two contradictory `message contains` phrases — because its boolean-
 * passthrough test matched the English word "and" case-insensitively. Of
 * the rest, "brute force attacks in the last hour" became
 * `category=brute_force`, a value no parser in server/parsers has ever
 * written (the engine already had a `bruteforce` source that reads category
 * AND message for brute/spray), "show me errors from yesterday" became
 * `last 48h`, "logins in the last 15 minutes" silently widened to 24 hours
 * because minutes were not a unit it knew, "top 10 domains queried" grouped
 * by source IP, and "powershell executions on srv-db-01" discarded both the
 * process and the host in favour of `category=windows`.
 *
 * THE RULES, stated once:
 *
 *   - Only an UPPER-CASE `OR` / `AND` is a boolean keyword expression. The
 *     English words are sentence glue.
 *   - A topic ("ransomware", "brute force", "lateral movement", "ssh") becomes
 *     the ExQL engine's own VIRTUAL SOURCE for it — a fuzzy match over
 *     category, source and message that the engine maintains — never an
 *     exact `category=` guess at a value the data may not carry. One source
 *     per query, most specific first; tests/nl-search-heuristic.test.ts
 *     parses every lead word in NL_TOPIC_RULES through the engine to prove
 *     each one is a source it recognises.
 *   - Evidence the analyst typed survives the topic: an IP, hash, CVE,
 *     ATT&CK id, port, event id, hostname-shaped token, domain, path, email,
 *     quoted phrase or tool name is kept as its own filter.
 *   - Time is passed through in the engine's own grammar: `last 15m`,
 *     `last 2w`, `yesterday`, `today`, `this week`, `this month`. Number
 *     words count ("last three days"). The engine's grammar is the only
 *     list; nothing here invents an approximation of it.
 *   - A field named in prose ("destination ports", "event id", "user
 *     agents", "processes") is resolved through the engine's columns and the
 *     ExNorm model (shared/exnorm.ts), so `top 10 destination ports` groups
 *     by the destination port. A phrase that resolves to nothing is emitted
 *     as-is so the engine refuses it with its own "unknown field — did you
 *     mean" answer, instead of silently grouping by source IP.
 *   - When nothing structured can be derived, the high-value literals of the
 *     sentence (and failing that its non-grammar words) run as a keyword
 *     search, OR-joined — a superset an analyst can narrow, never a false
 *     "no results" (see keywordFromProse).
 *
 * Pure: no server imports beyond two pure helpers, no I/O. The route passes
 * its filters object (time-range dropdown, custom bounds, level dropdown).
 */
import { keywordFromProse, isHighValueLiteral } from "./aiLogSearchFallback";
import { resolveExNormField } from "@shared/exnorm";

export interface NlTranslateFilters {
  timeRange?: string;
  startDate?: string;
  endDate?: string;
  logLevel?: string;
}

/** A topic rule: the words that name it, and the engine source (or first-class source) it becomes. */
export interface NlTopicRule {
  /** Matched against the lower-cased question. */
  re: RegExp;
  /** The lead word the ExQL engine resolves to a source (`auth`, `bruteforce`, `alerts`, …). */
  lead: string;
  /** Extra base filters the topic implies (e.g. `message:fail` for a failed login). */
  filters?: string[];
  /**
   * The word that named the topic is ALSO evidence to keep: "warnings from
   * nginx" is web logs that say nginx, not every proxy and CDN in the tenant.
   */
  literal?: boolean;
}

/**
 * Most specific first. Only the FIRST matching rule's lead word is used —
 * the engine reads one source per query — but every rule's `filters` are
 * applied when its words are present (a failed login is `auth message:fail`
 * even when "ssh" picked the source).
 *
 * Every lead word here is one the engine recognises at the head of a query;
 * the gate proves it by parsing `${lead} last 1h` through parseExQLQuery.
 */
export const NL_TOPIC_RULES: readonly NlTopicRule[] = [
  // ── First-class sources (not log rows) ──
  { re: /\balerts?\b/, lead: "alerts" },
  { re: /\boffenses?\b/, lead: "offenses" },
  { re: /\b(?:anomal(?:y|ies)|ueba\s*anomal)/, lead: "blade:anomalies" },
  { re: /\brisk\s*profil|\bentity\s*risk|\bueba\s*profil/, lead: "blade:profiles" },
  { re: /\biocs?\b|\bindicators?\s+of\s+compromise|\bthreat\s*intel/, lead: "iocs" },
  { re: /\bassets?\b|\basset\s*inventory/, lead: "assets" },
  { re: /\bplaybooks?\b|\bsoar\b/, lead: "playbooks" },
  { re: /\b(?:correlation|detection)\s+rules?\b/, lead: "rules" },
  // "user agents" is an HTTP header, not the collector fleet.
  { re: /\b(?<!user[\s-])(?:agents?|collectors?|sensors?)\b(?!\s*(?:string|header))/, lead: "agents" },

  // ── Attack techniques (the engine's own fuzzy sources) ──
  { re: /\bransom(?:ware)?\b/, lead: "ransomware" },
  { re: /\bbrute[\s-]*forc|\bpassword[\s-]*spray|\bcredential[\s-]*stuff|\bspray(?:ing)?\b/, lead: "bruteforce" },
  { re: /\bc2\b|\bc&c\b|\bcommand[\s-]*(?:and|&)[\s-]*control|\bbeacon(?:ing|s)?\b|\bcobalt\s*strike/, lead: "c2" },
  { re: /\blateral[\s-]*move|\bpass[\s-]*the[\s-]*(?:hash|ticket)|\bpivot(?:ing)?\b/, lead: "lateral" },
  { re: /\bexfil|\bdata[\s-]*(?:theft|leak|loss)|\bdlp\b/, lead: "exfil" },
  { re: /\bpowershell\b|\bpwsh\b|\bps1\b|\bscript\s*block/, lead: "powershell" },
  { re: /\bprivilege[\s-]*escalat|\bprivileged\b|\belevat(?:ed|ion)\b|\bsudo\b|\brunas\b|\buac\b/, lead: "privileged" },
  { re: /\bport[\s-]*scan|\bscann(?:ing|ed|er)\b|\brecon(?:naissance)?\b|\bnmap\b|\bmasscan\b/, lead: "scanning" },
  { re: /\bhoneypot|\bcanary|\bdeception\b|\bhoneytoken/, lead: "honeypot" },
  { re: /\binsider\b/, lead: "insider" },
  { re: /\bexploit|\bshellcode|\bbuffer\s*overflow/, lead: "exploit" },
  { re: /\bzero[\s-]*day|\b0day\b/, lead: "zeroday" },
  { re: /\bcrypto[\s-]*min|\bcoin[\s-]*min|\bminer\b|\bmining\b/, lead: "miner" },
  { re: /\bbackdoor|\bremote\s*access\s*trojan|\brat\b/, lead: "backdoor" },
  { re: /\bpentest|\bred[\s-]*team|\bpenetration\s*test/, lead: "pentest" },
  { re: /\btor\b|\bonion\b|\btor\s*exit/, lead: "tor" },
  { re: /\bregistry\b|\bregedit\b|\bhklm\b|\bhkcu\b/, lead: "registry" },
  { re: /\bscheduled\s*tasks?|\bschtasks|\bcron(?:tab|job)?s?\b|\btask\s*scheduler/, lead: "scheduler" },
  { re: /\bwmi\b|\bwmic\b/, lead: "wmi" },
  { re: /\bphish|\bspear\b/, lead: "phishing" },
  { re: /\bspam\b/, lead: "spam" },
  { re: /\bmalware|\bvirus|\btrojan|\bworm\b|\bbotnet|\bantivirus|\bav\s+detect/, lead: "malware" },

  // ── Protocols and auth systems ──
  { re: /\bssh[d]?\b/, lead: "ssh" },
  { re: /\brdp\b|\bremote\s*desktop|\bterminal\s*services/, lead: "rdp" },
  { re: /\bsmb\b|\bcifs\b|\bfile\s*share/, lead: "smb" },
  { re: /\bs?ftp\b/, lead: "ftp" },
  { re: /\btelnet\b/, lead: "telnet" },
  { re: /\bkerberos|\bkerberoast|\bticket\s*granting/, lead: "kerberos" },
  { re: /\bldap\b|\bactive\s*directory\b|\bdomain\s*controller/, lead: "ldap" },
  { re: /\bsaml\b|\bsso\b|\bsingle\s*sign[\s-]*on/, lead: "saml" },
  { re: /\boauth|\boidc\b/, lead: "oauth" },
  { re: /\bvpn\b/, lead: "vpn" },
  { re: /\bdhcp\b/, lead: "dhcp" },
  { re: /\bdns\b|\bdomain\s*(?:name\s*)?(?:resol|lookup|quer)/, lead: "dns" },

  // ── Vendors and platforms ──
  { re: /\baws\b|\bcloudtrail|\bamazon\b|\bs3\s*bucket/, lead: "aws" },
  { re: /\bazure\b|\bentra\b|\bazure\s*ad\b/, lead: "azure" },
  { re: /\bgcp\b|\bgoogle\s*cloud/, lead: "gcp" },
  { re: /\bo365\b|\boffice\s*365|\bmicrosoft\s*365|\bm365\b|\bexchange\s*online/, lead: "o365" },
  { re: /\bgsuite|\bgoogle\s*workspace/, lead: "gsuite" },
  { re: /\bokta\b/, lead: "okta" },
  { re: /\bcrowdstrike|\bfalcon\b|\bsentinel\s*one|\bsentinelone|\bcarbon\s*black|\bdefender\b|\bcylance|\bcybereason/, lead: "endpoint" },
  { re: /\bsnort\b|\bsuricata\b|\bzeek\b|\bdarktrace|\bvectra/, lead: "intrusion" },
  { re: /\bzscaler|\bbluecoat/, lead: "web" },
  { re: /\bapache\b|\bnginx\b|\bhttpd\b|\biis\b|\btomcat\b/, lead: "web", literal: true },
  { re: /\bcloudflare|\bakamai|\bfastly|\bcdn\b/, lead: "cdn" },
  { re: /\bnessus|\bqualys|\btenable|\brapid7|\bnexpose/, lead: "vuln" },
  { re: /\bpalo\s*alto|\bfortigate|\bfortinet|\bcheck\s*point|\bcheckpoint|\bjuniper|\bcisco\s*asa|\bfirepower|\bpfsense/, lead: "firewall" },
  { re: /\bproofpoint|\bmimecast|\bironport/, lead: "email" },

  // ── Log families ──
  { re: /\bsql\s*inject|\bsqli\b|\bxss\b|\bcross[\s-]*site|\bweb\s*(?:app(?:lication)?\s*)?attack|\bpath\s*traversal|\bcommand\s*inject|\bwaf\b|\blfi\b|\brfi\b|\bssrf\b/, lead: "waf" },
  // "external IPs" is the plural of IP, not an intrusion-prevention system.
  { re: /\bintrusion|\bids\/ips\b|\bids\b|\bips\s+(?:alert|signature|sensor|event|log)|\bsignature\s*(?:hit|match|alert)/, lead: "intrusion" },
  { re: /\bfirewall\b/, lead: "firewall" },
  { re: /\bwindows\b|\bevent\s*logs?\b|\bwinlog|\bwinevent/, lead: "winlog" },
  { re: /\bsysmon\b/, lead: "sysmon" },
  { re: /\blinux\b|\bsyslog\b|\bauditd\b|\bunix\b/, lead: "linux" },
  { re: /\bcontainer|\bdocker\b|\bk8s\b|\bkubernetes|\bpods?\b/, lead: "container" },
  { re: /\bcloud\b/, lead: "cloud" },
  { re: /\bendpoint|\bedr\b|\bworkstations?\b/, lead: "endpoint" },
  { re: /\bidentity\b|\biam\b|\bmfa\b|\bidentity\s*provider|\bidp\b/, lead: "iam" },
  { re: /\bdatabase|\bsql\s*quer|\bdb\s+(?:access|activity|logs?)|\bpostgres|\bmysql\b|\bmssql\b|\boracle\s*db|\bmongodb/, lead: "database" },
  { re: /\bnetflow|\bnetwork\s*(?:flows?|traffic)\b|\bflow\s*records?/, lead: "netflow" },
  { re: /\bapi\s*(?:gateway|abuse|calls?|requests?)|\brest\s*api|\bapi\b/, lead: "api" },
  { re: /\baudit\s*(?:logs?|trail|events?)|\baudit\b/, lead: "audit" },
  { re: /\bosquery/, lead: "osquery" },
  { re: /\bdevops|\bgithub|\bgitlab|\bjenkins|\bci\/cd|\bpipeline/, lead: "devops" },
  { re: /\bsecrets?\s*(?:manager|vault|access)|\bvault\b/, lead: "secrets" },
  { re: /\bbackup|\brestore\b|\bsnapshot/, lead: "backup" },
  { re: /\bmobile\b|\bmdm\b|\bbyod\b/, lead: "mobile" },
  { re: /\bscada|\bics\b|\bot\s*(?:network|device|security)|\bmodbus/, lead: "ot" },
  { re: /\bcompliance|\bpci\b|\bhipaa|\bgdpr|\bsox\b/, lead: "compliance" },
  { re: /\bemail|\bmail(?:box)?\b|\battachments?\b|\bsmtp\b/, lead: "email" },
  { re: /\bproxy|\bweb\b|\bhttp\b|\bwebsite|\burls?\b/, lead: "web" },
  { re: /\bvulnerab|\bcve\b|\bpatch(?:ing|es)?\b/, lead: "vuln" },
  // Generic authentication, last among topics so a protocol or product wins.
  { re: /\b(?:log[io]ns?|logons?|log(?:ged|ging)?\s+(?:in|on)(?:to)?\b|sign(?:ed)?[\s-]*(?:in|on)s?\b|authenticat|password|credential)/, lead: "auth" },
];

/**
 * Account and audit activity an analyst names by what happened, not by which
 * product logged it: "account lockouts", "new user accounts", "users added to
 * domain admins", "who cleared the event log". None of these is a log family,
 * so with no rule they fell through to an OR of every word in the sentence
 * ("account OR lockouts OR morning"). Each becomes the Windows event ids that
 * record it OR the words other platforms write for it — `message:` legs, never
 * bare keywords, because the engine refuses a bare keyword as one alternative
 * of an OR that sits beside an `ip:` filter.
 *
 * The matched words are removed before topics are read, so "cleared the
 * security event log" is the clearing, not a request for every Windows log.
 */
export interface NlActivityRule {
  re: RegExp;
  /** A base filter (or parenthesised OR of field predicates) for the activity. */
  filter: string;
  /** The source it implies, when the question names none. */
  lead?: string;
  /** A pipe the activity needs (applied before any aggregation). */
  pipe?: string;
  /** Words inside the match that are also evidence ("domain admins"), kept as a keyword. */
  keep?: RegExp;
}

export const NL_ACTIVITY_RULES: readonly NlActivityRule[] = [
  { re: /\block(?:ed)?[\s-]*outs?\b|\blockouts?\b|\baccounts?\s+(?:were\s+|was\s+|got\s+)?locked\b/, lead: "auth", filter: "message:lock" },
  { re: /\b(?:new|created?)\s+(?:\w+\s+){0,2}accounts?\b(?:\s+(?:were\s+|was\s+)?created)?|\baccounts?\s+(?:were\s+|was\s+|being\s+)?created\b|\buser(?:s)?\s+(?:were\s+|was\s+)?created\b|\buseradd\b/,
    filter: '(eventid:4720 OR message:"account was created" OR message:useradd OR message:"new user")' },
  { re: /\b(?:added|add(?:ing)?)\s+to\s+(?:the\s+)?(?:[\w-]+\s+){0,2}(?:groups?|admins|administrators|sudoers|wheel)\b|\bgroup\s+membership\s+chang|\bmembers?\s+(?:was\s+|were\s+)?added\b/,
    filter: '(eventid:4728 OR eventid:4732 OR eventid:4756 OR message:"added to" OR message:"member was added")',
    keep: /\b(domain\s+admins|enterprise\s+admins|schema\s+admins|administrators|sudoers|wheel)\b/ },
  { re: /\bclear(?:ed|s|ing)?\s+(?:the\s+)?(?:\w+\s+){0,2}(?:event\s+)?logs?\b|\blogs?\s+(?:was\s+|were\s+|got\s+)?(?:cleared|wiped)\b|\bwevtutil\s+cl\b/,
    filter: "(eventid:1102 OR eventid:104 OR message:cleared)" },
  { re: /\bpassword\s+(?:change|reset)s?\b|\b(?:changed?|reset)(?:s|ting)?\s+(?:\w+\s+)?passwords?\b/,
    filter: '(eventid:4723 OR eventid:4724 OR message:"password change" OR message:"password reset" OR message:"changed password" OR message:passwd)' },
  { re: /\bservices?\s+install(?:s|ed|ation|ations)?\b|\binstall(?:ed|s)?\s+(?:a\s+|new\s+)?services?\b|\bnew\s+services?\b/,
    filter: '(eventid:7045 OR eventid:4697 OR message:"service was installed" OR message:"service installed")' },
  { re: /\bencoded\s+(?:power\s*shell\s+)?commands?\b|\bbase64[\s-]*encoded\s+commands?\b/, filter: '"-enc"' },
  { re: /\bimpossible[\s-]*travel\b/, lead: "blade:anomalies", filter: "", pipe: "where anomalyType contains travel" },
];

/** Logon type N (Windows): 2 interactive, 3 network, 10 RDP, … — the engine's own shortcut. */
const LOGON_TYPE_RE = /\blogon\s*type\s*[:=]?\s*(\d{1,2})\b/i;

/**
 * Countries named in prose. Matched as words in the event (`country:` is the
 * engine's alias for exactly that), so the list needs only the spellings
 * analysts type. Two-letter codes are left out: "us", "in" and "it" are words.
 */
const COUNTRY_NAMES = [
  "north korea", "south korea", "hong kong", "united kingdom", "united states", "south africa", "saudi arabia",
  "russia", "china", "iran", "nigeria", "brazil", "india", "ukraine", "romania", "vietnam", "germany",
  "netherlands", "france", "canada", "mexico", "turkey", "pakistan", "israel", "japan", "singapore",
  "belarus", "syria", "venezuela", "cuba", "indonesia", "thailand", "philippines", "egypt", "australia",
  "poland", "italy", "spain", "bulgaria", "moldova", "kazakhstan", "bangladesh", "argentina", "colombia",
];
const COUNTRY_RE = new RegExp(String.raw`\b(${COUNTRY_NAMES.map((c) => c.replace(/\s+/g, String.raw`\s+`)).join("|")})\b`, "gi");

/** Words a negation applies to: "except from 10.0.0.5", "not on dc01", "excluding user bob". */
const NEGATION_RE = /\b(?:not|except|excluding|exclude|excluded|other\s+than|apart\s+from|aside\s+from|but\s+not|ignor(?:e|ing))\s+((?:(?:from|to|for|on|by|in|the|user|username|host|hostname|server|ip|address|source|account|country)\s+){0,3})([^\s,;!?()]+(?:\s+(?:korea|kingdom|states|africa|arabia|kong))?)/gi;

/** Byte thresholds: "over 100 MB", "larger than 2GB", "at least 500 kb". */
const SIZE_RE = /\b(over|more\s+than|greater\s+than|above|larger\s+than|bigger\s+than|exceeding|at\s+least)\s*(\d+(?:\.\d+)?)\s*(kb|kib|mb|mib|gb|gib|tb|bytes?)\b/i;
const SIZE_MULT: Record<string, number> = { b: 1, byte: 1, bytes: 1, kb: 1024, kib: 1024, mb: 1024 ** 2, mib: 1024 ** 2, gb: 1024 ** 3, gib: 1024 ** 3, tb: 1024 ** 4 };

/** An HTTP status named as one: "500 errors", "404s", "status 403", "http 502". */
const HTTP_STATUS_RE = /\b(?:status(?:\s+code)?\s*[:=]?\s*|http\s+)([1-5]\d{2})\b|\b([45]\d{2})s?\s+(?:errors?|responses?|status(?:es)?|codes?)\b|\b([45]\d{2})s\b/i;

/**
 * Accounts that are recognisable without a separator in their name. Anything
 * with a digit, dot, underscore, @, backslash or $ is account-shaped already.
 */
const WELL_KNOWN_ACCOUNTS = /^(?:root|admin|administrator|system|guest|sa|nobody|daemon|postgres|oracle|krbtgt)$/i;
const ACCOUNT_SHAPED = /^(?=[^\s]*[._@\\$\d])[a-z][\w.@\\$-]*$/i;
/** Words that follow "by" / "for" / "as" in a sentence and are never an account. */
const NOT_AN_ACCOUNT = /^(?:me|us|them|you|everyone|anyone|someone|nobody|any|all|each|every|the|a|an|this|that|these|those|now|then|today|yesterday|default|time|date|hour|hours|day|days|week|weeks|month|months|minute|minutes|count|volume|name|type|severity|level|table|chart|list|json|csv|example|instance|far|ip|ips|host|hosts|users?|accounts?|admins|non-?[\w-]+|unknown|external|internal|outside|inside|whom|which|what|who|how|please|thanks)$/i;

/** Sources whose "failures" are failed authentications, narrowed to messages that say so. */
const AUTH_FAMILY = new Set(["auth", "ssh", "rdp", "kerberos", "ldap", "vpn", "okta", "saml", "oauth", "smb", "ftp", "telnet", "iam"]);
const FAILURE_WORD_RE = /\b(?:fail(?:ed|ure|ures|ing)?|unsuccessful|rejected|invalid)\b/;

/** A failed/denied authentication narrows the auth source to messages that say so. */
const FAILED_AUTH_RE = /\b(?:fail(?:ed|ure|ures|ing)?|unsuccessful|invalid|wrong|bad|rejected|denied)\s+(?:\w+\s+){0,2}(?:log[io]ns?|logons?|sign[\s-]*ins?|auth(?:entication)?s?|passwords?|credentials?|attempts?)|\b(?:log[io]n|logon|authentication|password|sign[\s-]*in)\s+(?:fail|failure|failures|denied|rejected)/;

/** Tool and binary names an analyst means literally; they stay as message filters. */
const TOOL_WORDS = /\b(mimikatz|psexec|metasploit|meterpreter|wmic|rundll32|certutil|mshta|regsvr32|bitsadmin|lsass|ntdsutil|bloodhound|sharphound|netcat|ncat|ngrok|procdump|winrm|wscript|cscript|msiexec|cobalt|impacket|secretsdump|empire|sliver|chisel|plink|putty|anydesk|teamviewer)\b/g;
const BINARY_TOKEN = /^[\w.-]+\.(?:exe|dll|ps1|bat|cmd|vbs|js|sh|py|jar|msi)$/i;

/** Words a human says around a field name that are not part of it. */
const FIELD_PHRASE_NOISE = new Set([
  "the", "of", "by", "per", "for", "each", "all", "in", "on", "a", "an", "and", "or", "with", "from", "to",
  "queried", "seen", "observed", "affected", "involved", "distinct", "unique", "different", "top", "most",
  "common", "frequent", "active", "list", "show", "me", "find", "count", "number", "total", "which", "what",
  "who", "had", "has", "have", "were", "was", "are", "is", "did", "do", "does", "that", "this", "these",
  "those", "events", "event", "logs", "log", "records", "record", "entries", "entry", "hits", "results",
  "failed", "failures", "failure", "successful", "attempts", "attempt", "activity", "today", "yesterday",
  "last", "past", "week", "month", "hour", "hours", "day", "days", "minutes", "minute", "weeks", "months",
]);

/**
 * The subset of FIELD_PHRASE_NOISE that is pure grammar — words that cannot be
 * part of ANY field name. "count", "events" and "day" are noise around a field
 * name but are also things an analyst may mean, so an all-noise phrase is
 * reported with those words in it rather than silently becoming a column.
 */
const FIELD_PHRASE_GRAMMAR = new Set([
  "the", "of", "by", "per", "for", "each", "all", "in", "on", "a", "an", "and", "or", "with", "from", "to",
  "which", "what", "who", "that", "this", "these", "those", "show", "me", "find", "list",
  "had", "has", "have", "were", "was", "are", "is", "did", "do", "does",
]);

/**
 * The engine's own columns and their everyday names. Checked before ExNorm
 * so "host" means the hostname column and "ip" the source IP column, as the
 * rest of the product reads them.
 */
const ENGINE_FIELD_PHRASES: ReadonlyArray<[RegExp, string]> = [
  [/^(?:event[\s_-]*(?:ids?|codes?)|eventids?|eids?)$/, "event_id"],
  [/^event[\s_-]*actions?$/, "action"],
  [/^event[\s_-]*outcomes?$/, "outcome"],
  [/^(?:dest(?:ination)?|dst|target|remote)[\s_-]*(?:ip|ips|address(?:es)?|host)$/, "destinationIp"],
  [/^(?:source|src|origin|client|attacker|remote)?[\s_-]*(?:ip|ips|address(?:es)?)$/, "sourceIp"],
  [/^(?:dest(?:ination)?|dst|target)[\s_-]*ports?$/, "dest_port"],
  [/^(?:source|src)[\s_-]*ports?$/, "src_port"],
  [/^ports?$/, "port"],
  // THE TARGET IS A FIELD THE ENGINE CAN GROUP BY, not the word an analyst
  // happens to use for it. These four used to resolve to `hostname`, `domain`,
  // `country` and `tenant` — all of which the engine accepts in a `where` filter
  // (as a text shortcut over several columns) and NONE of which is a column a
  // log row carries one value of, so `top 10 hosts` answered one unlabelled
  // bucket holding every matched row. The replacements are the normalized paths
  // the ingest pipeline actually writes (server/logNormalizer.ts puts every
  // hostname spelling at `host.name`), and they are the same fields the engine's
  // own warning recommends — tests/nl-search-heuristic.test.ts asserts the two
  // tables agree, so the NL path and the warning cannot drift.
  [/^(?:host|hosts|hostnames?|machines?|devices?|servers?|computers?|systems?|boxes?|nodes?)$/, "host.name"],
  [/^(?:users?|usernames?|user[\s_-]*names?|accounts?|account[\s_-]*names?|logins?|identities|people|employees?|analysts?)$/, "user"],
  [/^(?:categor(?:y|ies)|event[\s_-]*categor(?:y|ies)|types?)$/, "category"],
  [/^(?:levels?|severit(?:y|ies)|log[\s_-]*levels?)$/, "level"],
  [/^(?:actions?|verdicts?|dispositions?|results?)$/, "action"],
  [/^(?:protocols?|proto|transports?)$/, "protocol"],
  [/^(?:sources?|log[\s_-]*sources?|products?|vendors?|devices?\s+types?|sensors?|feeds?)$/, "source"],
  [/^(?:sites?|websites?)$/, "url.domain"],
  [/^(?:domains?|fqdns?|hostnames?\s+queried)$/, "dns.question.name"],
  [/^(?:countr(?:y|ies)|geo|geolocation|locations?|nations?)$/, "source.geo.country_iso_code"],
  [/^(?:threat[\s_-]*scores?|risk[\s_-]*scores?|scores?)$/, "threatScore"],
  [/^(?:techniques?|ttps?|mitre(?:\s+techniques?)?|attack\s+techniques?)$/, "mitreTechnique"],
  [/^(?:tenants?|customers?|orgs?|organi[sz]ations?)$/, "tenantId"],
];

function singular(word: string): string[] {
  const out = [word];
  if (/ies$/.test(word)) out.push(word.replace(/ies$/, "y"));
  if (/(?:sses|shes|ches|xes)$/.test(word)) out.push(word.replace(/es$/, ""));
  if (/s$/.test(word) && !/ss$/.test(word)) out.push(word.replace(/s$/, ""));
  return out;
}

/**
 * The ExQL field a phrase names: an engine column first, then an ExNorm
 * field by any of its spellings (folded, singular, trailing words). Returns
 * the analyst's own words joined with `_` when nothing resolves, so the
 * engine answers "unknown field — did you mean …" rather than this code
 * guessing a column.
 */
export function resolveNlField(phrase: string): string {
  const raw = phrase.toLowerCase().replace(/[^a-z0-9\s_.-]/g, " ").split(/\s+/).filter(Boolean);
  const words = raw.filter((w) => !FIELD_PHRASE_NOISE.has(w));
  if (words.length === 0) {
    // NEVER sourceIp. This line used to return it, which contradicted the
    // docstring directly above and made "by event count", "top 5 events" and
    // "events by day" group by the source IP — a column the analyst never named,
    // reported with no warning. Every word of the phrase is in
    // FIELD_PHRASE_NOISE here, so there is nothing to resolve; hand the
    // analyst's own content words to the engine and let it answer "cannot group
    // by that" with its did-you-mean. A phrase of pure grammar ("by the", "per")
    // names nothing at all, and `source` is both the engine's own default for
    // `top`/`rare` and a real groupable column.
    const own = raw.filter((w) => !FIELD_PHRASE_GRAMMAR.has(w));
    return own.length ? own.join("_") : "source";
  }
  // Longest spans first, each tried against the engine's columns and then
  // ExNorm before any shorter span — so "user agents" is the User-Agent
  // header, not the user column its first word happens to name.
  const candidates: string[] = [];
  for (let len = raw.length; len >= 1; len--) {
    for (let start = 0; start + len <= raw.length; start++) {
      const span = raw.slice(start, start + len);
      if (span.every((w) => FIELD_PHRASE_NOISE.has(w))) continue;
      candidates.push(span.join(" "));
    }
  }
  for (const c of candidates) {
    for (const [re, field] of ENGINE_FIELD_PHRASES) if (re.test(c)) return field;
    const parts = c.split(" ");
    const last = parts[parts.length - 1];
    for (const s of singular(last)) {
      const f = resolveExNormField([...parts.slice(0, -1), s].join(" "));
      if (f) return f.short;
    }
  }
  return words.join("_");
}

/** True when a single word names a column ("host", "severity", "country") rather than a value. */
function fieldNamed(word: string): boolean {
  const w = word.toLowerCase();
  if (ENGINE_FIELD_PHRASES.some(([re]) => re.test(w))) return true;
  return singular(w).some((s) => resolveExNormField(s) != null);
}

const NUMBER_WORDS: Record<string, number> = {
  one: 1, two: 2, three: 3, four: 4, five: 5, six: 6, seven: 7, eight: 8, nine: 9, ten: 10, eleven: 11, twelve: 12,
  fifteen: 15, twenty: 20, "twenty-four": 24, "twenty four": 24, thirty: 30, forty: 40, "forty-five": 45,
  "forty five": 45, fifty: 50, sixty: 60, ninety: 90, hundred: 100, a: 1, an: 1,
};
const NUMBER_WORD_RE = Object.keys(NUMBER_WORDS).sort((a, b) => b.length - a.length).join("|");

const RELATIVE_TIME_RE = new RegExp(
  String.raw`\b(?:(?:in|over|during|for|within|from|since)\s+)?(?:the\s+)?(?:last|past|previous|prior|recent)\s+(?:(\d+|${NUMBER_WORD_RE})\s+)?(min(?:ute)?s?|hours?|hrs?|days?|weeks?|wks?|months?|quarters?|years?)\b`,
  "i",
);
const COMPACT_TIME_RE = /\b(?:last|past)\s+(\d+)\s*([mhdw])\b/i;
const NAMED_TIME_RE = /\b(today|yesterday|this\s+week|this\s+month|this\s+year|last\s+week|last\s+month|last\s+quarter|last\s+year)\b/i;
const ISO_DATE = String.raw`\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}(?::\d{2})?Z?)?`;
const BETWEEN_RE = new RegExp(String.raw`\bbetween\s+(${ISO_DATE})\s+and\s+(${ISO_DATE})\b`, "i");
const SINCE_RE = new RegExp(String.raw`\b(?:since|after|from|starting)\s+(${ISO_DATE})\b`, "i");
const UNTIL_RE = new RegExp(String.raw`\b(?:before|until|till|through|up\s+to|ending)\s+(${ISO_DATE})\b`, "i");

const PART_OF_TODAY_RE = /\b(?:(?:in\s+|during\s+)?this\s+(?:morning|afternoon|evening)|tonight|earlier\s+today|so\s+far\s+today|since\s+(?:midnight|noon|\d{1,2}(?::\d{2})?\s*(?:am|pm)|\d{1,2}:\d{2}))\b/i;
const OVERNIGHT_RE = /\b(?:last\s+night|overnight)\b/i;
const WEEKDAYS = ["sunday", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday"];
const WEEKDAY_RE = /\b(?:(since|from|after|starting|on)\s+)?(last\s+)?(sunday|monday|tuesday|wednesday|thursday|friday|saturday)\b/i;

/** The engine's own time tokens, as a model emits them, so a window can be replaced. */
const MODEL_TIME_TOKENS = [
  /\blast\s+\d+\s*(?:s|m|h|d|w|min(?:ute)?s?|hours?|days?|weeks?)\b/gi,
  /\b(?:today|yesterday|this\s+week|this\s+month|this\s+year|last\s+week|last\s+month|last\s+quarter|last\s+year)\b/gi,
];

/**
 * The query with its relative or named time window replaced by `token`.
 * Explicit `after` / `before` / `between` bounds are the analyst's and are
 * left alone. The token is a base filter, so it goes before the first pipe.
 */
export function rebaseTimeWindow(exql: string, token: string): string {
  const pipeIdx = exql.indexOf("|");
  let base = pipeIdx >= 0 ? exql.slice(0, pipeIdx) : exql;
  const tail = pipeIdx >= 0 ? exql.slice(pipeIdx) : "";
  for (const re of MODEL_TIME_TOKENS) base = base.replace(re, " ");
  base = `${base.replace(/\s{2,}/g, " ").trim()} ${token}`.trim();
  return tail ? `${base} ${tail}` : base;
}

/**
 * The time token for a question, in the engine's grammar, and the question
 * with that phrase removed. "last week" is the past seven days here — an
 * analyst asking for last week's failed logins means recency, not the
 * previous calendar week the engine's own `last week` token denotes.
 */
export function extractTimeToken(q: string): { token: string | null; rest: string } {
  // Explicit dates first: "between 2026-07-01 and 2026-07-02", "since
  // 2026-07-01", "until 2026-07-02" — in the engine's after/before/between
  // grammar, which the route treats as the analyst's own bounds.
  const between = q.match(BETWEEN_RE);
  if (between) return { token: `between ${between[1]} and ${between[2]}`, rest: q.replace(BETWEEN_RE, " ") };
  const since = q.match(SINCE_RE);
  const until = q.match(UNTIL_RE);
  if (since || until) {
    const bounds = [since ? `after ${since[1]}` : "", until ? `before ${until[1]}` : ""].filter(Boolean).join(" ");
    return { token: bounds, rest: q.replace(SINCE_RE, " ").replace(UNTIL_RE, " ") };
  }
  const compact = q.match(COMPACT_TIME_RE);
  if (compact) return { token: `last ${compact[1]}${compact[2]}`, rest: q.replace(COMPACT_TIME_RE, " ") };
  const rel = q.match(RELATIVE_TIME_RE);
  if (rel) {
    const n = rel[1] ? (/^\d+$/.test(rel[1]) ? parseInt(rel[1], 10) : NUMBER_WORDS[rel[1].toLowerCase()] ?? 1) : 1;
    const unit = rel[2].toLowerCase();
    const token = /^min/.test(unit) ? `last ${n}m`
      : /^h/.test(unit) ? `last ${n}h`
      : /^d/.test(unit) ? `last ${n}d`
      : /^w/.test(unit) ? `last ${n}w`
      : /^month/.test(unit) ? `last ${n * 30}d`
      : /^quarter/.test(unit) ? `last ${n * 90}d`
      : `last ${n * 365}d`;
    return { token, rest: q.replace(RELATIVE_TIME_RE, " ") };
  }
  // Parts of today. The engine has no clock-time token, so "this morning" and
  // "since 9am" are today: a superset of what was asked, never a miss. They
  // used to fall through to the keyword fallback, which searched the message
  // text for the word "morning".
  const partOfToday = q.match(PART_OF_TODAY_RE);
  if (partOfToday) return { token: "today", rest: q.replace(PART_OF_TODAY_RE, " ") };
  const overnight = q.match(OVERNIGHT_RE);
  if (overnight) return { token: "last 24h", rest: q.replace(OVERNIGHT_RE, " ") };
  // A weekday is the most recent one (a week ago when it is today and the
  // analyst said "last Monday"). "since/from Monday" runs to now; "on Monday"
  // is that day alone. Calendar days are UTC, as the engine's `today` is.
  const weekday = q.match(WEEKDAY_RE);
  if (weekday) {
    const want = WEEKDAYS.indexOf(weekday[3].toLowerCase());
    const now = new Date();
    let back = (now.getUTCDay() - want + 7) % 7;
    if (back === 0 && weekday[2]) back = 7;
    const day = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() - back));
    const iso = (d: Date): string => d.toISOString().slice(0, 10);
    const open = weekday[1] && /^(?:since|from|after|starting)$/i.test(weekday[1].trim());
    const token = open ? `after ${iso(day)}` : `between ${iso(day)} and ${iso(new Date(day.getTime() + 86_400_000))}`;
    return { token, rest: q.replace(WEEKDAY_RE, " ") };
  }
  const named = q.match(NAMED_TIME_RE);
  if (named) {
    const name = named[1].toLowerCase().replace(/\s+/g, " ");
    const token = name === "last week" ? "last 7d" : name === "last month" ? "last 30d"
      : name === "last quarter" ? "last 90d" : name === "last year" ? "last 365d" : name;
    return { token, rest: q.replace(NAMED_TIME_RE, " ") };
  }
  return { token: null, rest: q };
}

const USER_STOPWORDS = /^(today|yesterday|last|this|week|month|year|day|hour|by|and|or|the|from|with|in|on|of|all|any|name|named|account|accounts|activity|logins?|behavior|agents?|who|that|which|was|is|had|has|did|sessions?|list|count)$/i;
/** Possessives that are grammar, not an account: "today's", "it's", "what's", "the host's". */
const POSSESSIVE_NOISE = new Set(["today", "yesterday", "week", "month", "year", "tonight", "it", "let", "what", "who", "that", "there", "here", "where", "how", "she", "he", "one", "everyone", "someone", "anyone", "host", "server", "user", "account", "tenant", "company", "team", "world", "system", "network", "firewall", "domain", "machine", "device", "admin"]);

/** A hostname-shaped token ("dc01", "srv-db-01", "web2") named right after a host cue. */
function hostCued(text: string, tok: string): boolean {
  if (!/^[a-z][\w-]*\d[\w-]*$/i.test(tok) || /\./.test(tok) || tok.length < 3) return false;
  const cue = new RegExp(String.raw`\b(?:on|into|onto|host|hostname|server|machine|device|workstation|computer|endpoint|box|node)\s+${tok.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?=$|[\s,;.!?])`, "i");
  return cue.test(text);
}

/**
 * Literal evidence as an ExQL keyword: quoted, so the engine matches it whole,
 * anywhere in the event — message, host, user, addresses and every payload
 * value — and no routing word inside it is read as a log family. These were
 * `message:<tok>` filters, which looked only at the message text: a host name
 * carried in the event's source and payload returned nothing.
 */
function keywordLiteral(tok: string): string {
  return `"${tok.replace(/"/g, "")}"`;
}

/** Pure keyword/boolean expressions — `mimikatz OR powershell`, `fin-db-07 NOT jsmith` — are ExQL already, not prose. */
function isBooleanKeywordExpression(query: string): boolean {
  return /\s(?:OR|AND|NOT)\s/.test(query) &&
    !/\b(?:alerts?|offenses?|last|today|yesterday|this\s+(?:week|month|year)|top\s+\d|count\s+by|most\s+(?:common|frequent)|timeline|show|find|search|list)\b/i.test(query);
}

/**
 * Translate a plain-English search into ExQL. `filters` carries the page's
 * shared controls: the Time Range dropdown (`24h`, `last 7d`, `custom`,
 * `all`), custom bounds, and the Level dropdown.
 */
export function translateNaturalLanguageToExQL(query: string, filters: NlTranslateFilters): string {
  const trimmed = query.trim();
  if (isBooleanKeywordExpression(trimmed)) return trimmed;

  const base: string[] = [];      // base filters after the source
  const pipes: string[] = [];
  let lead: string | null = null;
  let rest = ` ${trimmed} `;

  // ── Quoted phrases: the analyst saying "this exact text". ──
  for (const m of trimmed.matchAll(/"([^"]{2,})"|'([^']{2,})'/g)) {
    const phrase = (m[1] ?? m[2]).trim().replace(/"/g, "");
    if (phrase) base.push(keywordLiteral(phrase));
    rest = rest.replace(m[0], " ");
  }

  // ── Negation: "except from 10.0.0.5", "not on dc01", "excluding user bob".
  // The word that follows is evidence like any other and is extracted below;
  // it is only remembered here so its filter is emitted as `NOT …`. Without
  // this, "failed logins except from 10.0.0.5" searched for that address ONLY
  // — the exact opposite of the question, with nothing on screen to say so. ──
  const negated = new Set<string>();
  rest = rest.replace(NEGATION_RE, (_m, glue: string, tok: string) => {
    negated.add(tok.replace(/^[."']+|[."']+$/g, "").replace(/\s+/g, " ").toLowerCase());
    return ` ${glue}${tok} `;
  });
  const not = (tok: string, expr: string): string => (negated.has(tok.toLowerCase()) ? `NOT ${expr}` : expr);

  // ── Indicators the analyst typed. Each is removed from the residual text. ──
  const take = (re: RegExp, emit: (m: RegExpMatchArray) => string | null): void => {
    for (const m of Array.from(rest.matchAll(re))) {
      const token = emit(m);
      if (token) base.push(token);
      rest = rest.replace(m[0], " ");
    }
  };
  // An address is either end unless the analyst said which: "destination is
  // 8.8.8.8" is the destination column, "source ip 10.1.1.1" the source one.
  {
    const snapshot = rest;
    for (const m of Array.from(snapshot.matchAll(/\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?:\/\d{1,2})?\b/g))) {
      const before = snapshot.slice(Math.max(0, (m.index ?? 0) - 40), m.index);
      const tok = m[0].trim();
      const expr = tok.includes("/") ? `net:${tok}`
        : /(?:dest(?:ination)?|dst|target)(?:\s+(?:ip|address|host))?\s*(?:is|=|:|of|was)?\s*$/i.test(before) ? `dst:${m[1]}`
        : /(?:source|src|origin)(?:\s+(?:ip|address))?\s*(?:is|=|:|of|was)?\s*$/i.test(before) ? `src:${m[1]}`
        : `ip:${m[1]}`;
      base.push(not(tok, expr));
      rest = rest.replace(m[0], " ");
    }
  }
  take(/\bCVE-\d{4}-\d{4,7}\b/gi, (m) => `cve:${m[0].toUpperCase()}`);
  take(/\bT\d{4}(?:\.\d{3})?\b/g, (m) => `mitre:${m[0].toUpperCase()}`);
  take(/\b([a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})\b/gi, (m) => `hash:${m[1].toLowerCase()}`);
  take(/\bevent\s*id\s*[:=#]?\s*(\d{3,5})\b/gi, (m) => `eventid:${m[1]}`);
  take(/\b(4624|4625|4648|4672|4688|4697|4698|4720|4722|4724|4726|4728|4732|4740|4756|4768|4769|4771|4776|1102|7045|4104)\b/g, (m) => `eventid:${m[1]}`);
  take(/\b(?:on\s+|dst\s+|destination\s+|to\s+)?port\s*[:=]?\s*(\d{1,5})\b/gi, (m) => (Number(m[1]) <= 65535 ? `port:${m[1]}` : null));

  // Usernames: "user jdoe", "user: jdoe", "for user jdoe", "did jdoe log in"
  // — never the grammar that follows the word ("logins by user today"), and
  // never the plural's own "s" ("usernames").
  // The preposition goes with it: "logins by user jdoe" must not leave a bare
  // "by" for the aggregation pass to group the rest of the sentence by.
  const userMatch = rest.match(/(?:\b(?:by|for|as|from)\s+)?\buser(?:name)?(?:\s*[:=]\s*|\s+)(\w[\w.@-]*)/i)
    ?? rest.match(/\b(?:did|for|by|as|account)\s+([a-z][\w.@-]*)\s+(?:log|logged|sign|signed|authenticat)/i)
    // A possessive names its owner: "jdoe's logins", "svc_backup's sessions".
    ?? (() => { const m = rest.match(/\b([a-z][\w.-]{2,})'s\b/i); return m && !POSSESSIVE_NOISE.has(m[1].toLowerCase()) ? m : null; })();
  let haveUser = false;
  if (userMatch && !USER_STOPWORDS.test(userMatch[1]) && !NL_TOPIC_RULES.some((r) => r.re.test(userMatch[1].toLowerCase()))) {
    base.push(not(userMatch[1], `user:${userMatch[1]}`));
    rest = rest.replace(userMatch[0], " ");
    haveUser = true;
  }

  // ── Activity the analyst named by what happened (NL_ACTIVITY_RULES). ──
  const activityPipes: string[] = [];
  for (const rule of NL_ACTIVITY_RULES) {
    const re = new RegExp(rule.re.source, "gi");
    const hit = rest.match(re);
    if (!hit) continue;
    if (rule.keep) for (const h of hit) { const k = h.match(new RegExp(rule.keep.source, "i")); if (k) base.push(keywordLiteral(k[1].toLowerCase().replace(/\s+/g, " "))); }
    if (rule.lead && !lead) lead = rule.lead;
    if (rule.filter && !base.includes(rule.filter)) base.push(rule.filter);
    if (rule.pipe) activityPipes.push(rule.pipe);
    rest = rest.replace(re, " ");
  }
  const logonType = rest.match(LOGON_TYPE_RE);
  if (logonType) {
    base.push(`logontype:${logonType[1]}`);
    if (!lead) lead = "auth";
    rest = rest.replace(LOGON_TYPE_RE, " ");
  }

  // ── An HTTP status ("500 errors", "404s"): a code to match, and NOT a log
  // level — an access log records a 500 at info. ──
  const httpStatus = rest.match(HTTP_STATUS_RE);
  if (httpStatus) {
    base.push(keywordLiteral(httpStatus[1] ?? httpStatus[2] ?? httpStatus[3]));
    rest = rest.replace(HTTP_STATUS_RE, " ");
  }

  // ── A size threshold is a comparison on bytes, applied before any aggregation. ──
  const size = rest.match(SIZE_RE);
  if (size) {
    const n = Math.round(parseFloat(size[2]) * (SIZE_MULT[size[3].toLowerCase()] ?? 1));
    activityPipes.push(`where bytes ${/^at\s+least$/i.test(size[1]) ? ">=" : ">"} ${n}`);
    rest = rest.replace(SIZE_RE, " ");
  }

  // ── Countries: words in the event. Two or more are alternatives ("china or
  // north korea") — written as `message:` legs, which the engine accepts
  // beside any other filter. ──
  const countries = Array.from(new Set(Array.from(rest.matchAll(COUNTRY_RE), (m) => m[1].toLowerCase().replace(/\s+/g, " "))));
  if (countries.length) {
    const pos = countries.filter((c) => !negated.has(c));
    const neg = countries.filter((c) => negated.has(c));
    const one = (c: string): string => (/\s/.test(c) ? `message:"${c}"` : `country:${c}`);
    if (pos.length === 1) base.push(one(pos[0]));
    else if (pos.length > 1) base.push(`(${pos.map((c) => `message:"${c}"`).join(" OR ")})`);
    for (const c of neg) base.push(`NOT ${one(c)}`);
    rest = rest.replace(COUNTRY_RE, " ").replace(/\s+or\s+(?=\s)/gi, " ");
  }

  // Threat score thresholds: "threat score above 90", "risk score over 70",
  // "high threat score" (no number → the high band).
  const scoreMatch = rest.match(/\b(?:threat|risk)\s*scores?\s*(?:events?\s*|logs?\s*|of\s*)?(above|over|greater\s+than|more\s+than|exceeding|at\s+least|>=|>|below|under|less\s+than|<=|<)\s*(\d{1,3})\b/i);
  if (scoreMatch) {
    const op = /^(?:above|over|greater|more|exceeding|>)$/i.test(scoreMatch[1]) ? ">"
      : /^(?:at\s+least|>=)$/i.test(scoreMatch[1]) ? ">="
      : /^(?:below|under|less|<)$/i.test(scoreMatch[1]) ? "<" : "<=";
    base.push(`score:${op}${scoreMatch[2]}`);
    rest = rest.replace(scoreMatch[0], " ");
  } else if (/\bhigh\s*(?:threat|risk)\s*scores?\b/i.test(rest)) {
    base.push("score:>70");
    rest = rest.replace(/\bhigh\s*(?:threat|risk)\s*scores?\b/i, " ");
  }

  // ── Time, in the engine's grammar. ──
  const time = extractTimeToken(rest);
  rest = time.rest;

  // ── The account named after "by" / "as" / "for": "logins by svc_backup",
  // "ssh logins as root", "critical alerts for jdoe". Read after time, so
  // "for monday" is gone already. The word must look like an account (a
  // separator or digit in it, or a well-known one like root), or be the last
  // word of the question — "lookups for weird long domains" names no one. A
  // word that names a field ("by host"), a topic or a time bucket is grammar,
  // and stays for the aggregation below. These used to be lost, and "sudo
  // commands run by root" grouped by a column called `root`. ──
  if (!haveUser) {
    for (const m of Array.from(rest.matchAll(/\b(by|as|for)\s+(?:the\s+)?(?:user|account|username)?\s*([a-z][\w.@\\$-]*)(?=$|[\s,;!?])/gi))) {
      const cand = m[2].replace(/[.]+$/, "");
      if (NOT_AN_ACCOUNT.test(cand) || USER_STOPWORDS.test(cand) || FIELD_PHRASE_NOISE.has(cand.toLowerCase())) continue;
      if (BINARY_TOKEN.test(cand) || hostCued(rest, cand) || NL_TOPIC_RULES.some((r) => r.re.test(cand.toLowerCase()))) continue;
      if (fieldNamed(cand)) continue;
      // A host- or identifier-shaped literal ("WIN-7HJKL2", "fin-db-07") stays
      // literal evidence, matched anywhere in the event: a digit and a hyphen
      // do not make an account. A dot, underscore, @, backslash or $ does.
      if (isHighValueLiteral(cand) && !/[._@\\$]/.test(cand) && !WELL_KNOWN_ACCOUNTS.test(cand)) continue;
      const after = rest.slice((m.index ?? 0) + m[0].length).replace(/[\s,;.!?]+/g, " ").trim();
      if (!(WELL_KNOWN_ACCOUNTS.test(cand) || ACCOUNT_SHAPED.test(cand) || after === "")) continue;
      base.push(not(cand, `user:${cand}`));
      rest = rest.replace(m[0], " ");
      break;
    }
  }

  // ── Literal evidence: identifiers, hostnames, domains, paths, binaries. ──
  // Found before topics are read, so a token like AUDIT-B47-LIVE-STREAM is
  // evidence to match, never the word "audit" naming a log family.
  const escapeRe = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const literalTokens = rest.split(/[\s,;!?()[\]{}<>]+/)
    .map((t) => t.replace(/^[."']+|[."']+$/g, ""))
    .filter((t) => t && !/[|"']/.test(t) && (BINARY_TOKEN.test(t) || isHighValueLiteral(t) || hostCued(rest, t)));
  // Read now: the topic pass below removes "logged into", which is the cue.
  const hostTokens = new Set(literalTokens.filter((t) => hostCued(rest, t)));
  let topicText = rest;
  for (const tok of literalTokens) topicText = topicText.replace(new RegExp(String.raw`(^|[\s,;])${escapeRe(tok)}(?=$|[\s,;.!?])`, "g"), "$1 ");
  const q = topicText.toLowerCase();

  // ── Topic → the engine's source for it. One source; every matching rule's filters. ──
  const topicFilters: string[] = [];
  for (const rule of NL_TOPIC_RULES) {
    if (!rule.re.test(q)) continue;
    if (!lead) lead = rule.lead;
    if (rule.filters) topicFilters.push(...rule.filters);
    if (rule.literal) for (const m of q.matchAll(new RegExp(rule.re.source, "g"))) topicFilters.push(keywordLiteral(m[0].trim()));
    rest = rest.replace(new RegExp(rule.re.source, rule.re.flags.includes("g") ? rule.re.flags : rule.re.flags + "g"), " ");
  }
  if (FAILED_AUTH_RE.test(q)) {
    if (!lead || lead === "auth") lead = "auth";
    topicFilters.push("message:fail");
  } else if (lead && AUTH_FAMILY.has(lead) && FAILURE_WORD_RE.test(q)) {
    topicFilters.push("message:fail");
  }
  for (const f of topicFilters) if (!base.includes(f)) base.push(f);

  // ── Tool names and binaries: literal evidence, matched anywhere in the event. ──
  for (const m of Array.from(rest.matchAll(TOOL_WORDS))) {
    base.push(keywordLiteral(m[1].toLowerCase()));
    rest = rest.replace(m[0], " ");
  }

  // ── Actions and levels. ──
  // With no log family named, "blocked" / "denied" / "dropped" IS the family:
  // the engine's word for it covers every product's spelling of the outcome
  // (action block/deny/drop/reject) and the events that say it in their text —
  // "The Windows Firewall has blocked…" carries no action column at all, so
  // `action=block` alone missed it. Under a named family the column is the
  // precise refinement and stays.
  const actionOrFamily = (action: string, family: string): void => {
    if (!lead) lead = family;
    else base.push(`action=${action}`);
  };
  // "not blocked" is what got through.
  const negAction = [...negated].some((t) => /^(?:blocked|denied|dropped)$/.test(t));
  if (negAction) base.push("action=allow");
  else if (/\b(?:blocked|blocks?|blocking)\b/i.test(q)) actionOrFamily("block", "blocked");
  else if (/\b(?:denied|den(?:y|ies|ials?))\b/i.test(q)) actionOrFamily("deny", "denied");
  else if (/\b(?:dropped|drops?)\b/i.test(q)) actionOrFamily("drop", "dropped");
  else if (/\b(?:allowed|allows?|permitted|accepted)\b/i.test(q)) base.push("action=allow");

  if (/\bcritical\b/i.test(q)) base.push("level=error");
  else if (/\bhigh[\s-]*(?:severity|risk|priority)\b/i.test(q)) base.push("level=error");
  else if (!httpStatus && /\berrors?\b/i.test(q)) base.push("level=error");
  else if (/\bwarn(?:ing)?s?\b/i.test(q)) base.push("level=warn");
  else if (filters.logLevel && filters.logLevel !== "all") base.push(`level=${filters.logLevel}`);

  // ── Aggregations. The field is resolved through the engine and ExNorm. ──
  const afterBy = /\b(?:by|per|for\s+each)\b/i.test(rest) ? rest.split(/\b(?:by|per|for\s+each)\b/i).slice(1).join(" ") : "";
  const beforeBy = afterBy ? rest.split(/\b(?:by|per|for\s+each)\b/i)[0] : rest;
  // "by day", "per hour", "for each week" name a TIME BUCKET, not a field. They
  // were passed to resolveNlField, whose every word is noise, which returned
  // `sourceIp` — so "show me events by day" became
  // `count by sourceIp | timechart span=1d count`: a grouping by a column the
  // analyst never named, in front of the chart they asked for. The timechart
  // emission below owns these phrases; the aggregation above must not claim them.
  const TIME_BUCKET_BY = /^(?:the\s+|each\s+|every\s+|calendar\s+)*(?:minute|minutes|hour|hours|hourly|day|days|daily|week|weeks|weekly|month|months|monthly)(?:\s+of\s+(?:the\s+)?(?:day|week|month|year))?\s*$/i;
  const byIsTimeBucket = afterBy.trim() !== "" && TIME_BUCKET_BY.test(afterBy.trim());
  /** The by-phrase as a GROUP FIELD: empty when it is really a time bucket. */
  const groupBy = byIsTimeBucket ? "" : afterBy;
  const metric = /\b(?:threat|risk)\s*score/i.test(rest) ? "threatScore" : /\bbytes?\b/i.test(rest) ? "bytes" : null;
  const statFn = metric && (
    /\b(?:average|avg|mean)\b/i.test(rest) ? "avg" : /\b(?:sum|total)\b/i.test(rest) ? "sum"
    : /\b(?:maximum|max|highest|peak)\b/i.test(rest) ? "max" : /\b(?:minimum|min|lowest)\b/i.test(rest) ? "min"
    : /\bmedian\b/i.test(rest) ? "median" : /\b(?:standard\s*deviation|stddev)\b/i.test(rest) ? "stddev"
    : /\b(?:95th|p95)\b/i.test(rest) ? "p95" : null);

  const topMatch = rest.match(/\btop\s+(\d+)?\s*([a-z][\w\s.-]*?)(?=\s*(?:\bby\b|\bper\b|$))/i);
  const rareMatch = rest.match(/\b(?:rare|rarest|least\s+(?:common|frequent)|uncommon|unusual)\s*(\d+)?\s*([a-z][\w\s.-]*?)(?=\s*(?:\bby\b|\bper\b|$))/i);
  const mostMatch = rest.match(/\b(?:most\s+(?:common|frequent|active|seen|prolific|used|talkative)|noisiest|loudest|busiest|chattiest)\s+([a-z][\w\s.-]*?)(?=\s*(?:\bby\b|\bper\b|$))/i);
  const whichMatch = rest.match(/\b(?:which|what|who)\s+([a-z][\w\s-]*?)\s+(?:had|have|has|generated|produced|made|triggered|caused|sent|send|sends|received|receive|saw|logged|ran|did|were|are|was|is|got|talk|talks|talked|connect|connects|connected|access|accessed|use|used|hit)\b[\s\S]*\bmost\b/i);
  const countByMatch = rest.match(/\b(?:count(?:ed)?|group(?:ed)?|grouped|broken\s+down|break(?:ed)?\s+down|breakdown|split|aggregate[d]?|summari[sz]e[d]?)\s+by\s+([a-z][\w\s.-]*)/i);
  const howManyBy = /\b(?:how\s+many|number\s+of|count\s+of|volume\s+of|total\s+(?:number\s+)?of)\b/i.test(rest);

  pipes.push(...activityPipes);
  const aggStart = pipes.length;
  if (topMatch) {
    const field = resolveNlField(topMatch[2]);
    const n = topMatch[1] ?? "10";
    if (groupBy) {
      // "top 3 users by country" USED to become `count by user, country` — the
      // N silently dropped and no ordering, so the analyst got every pair in
      // whatever order the engine returned and had to find the top three by eye.
      // `top` cannot take two fields, so the ordering and the limit are spelled
      // out: this is what `top N` means, over a pair of keys.
      pipes.push(`count by ${field}, ${resolveNlField(groupBy)}`, "sort count desc", `head ${n}`);
    } else {
      pipes.push(`top ${n} ${field}`);
    }
  } else if (rareMatch) {
    pipes.push(`rare ${rareMatch[1] ?? "10"} ${resolveNlField(rareMatch[2])}`);
  } else if (mostMatch) {
    pipes.push(`top 10 ${resolveNlField(mostMatch[1])}`);
  } else if (whichMatch) {
    pipes.push(`top 10 ${resolveNlField(whichMatch[1])}`);
  } else if (statFn && metric) {
    pipes.push(`stats ${statFn}(${metric}) by ${groupBy ? resolveNlField(groupBy) : "category"}`);
  } else if (/\b(?:unique|distinct|different)\b/i.test(rest)) {
    const subject = beforeBy.replace(/\b(?:unique|distinct|different)\b/i, " ");
    pipes.push(groupBy ? `stats distinct(${resolveNlField(subject)}) by ${resolveNlField(groupBy)}` : `dedup ${resolveNlField(subject)}`);
  } else if (countByMatch && !byIsTimeBucket) {
    pipes.push(`count by ${resolveNlField(countByMatch[1])}`);
  } else if (howManyBy) {
    // "how many events per day" asks for the chart, not a total AND a chart:
    // this used to emit a bare `count` in front of the timechart below.
    if (groupBy) pipes.push(`count by ${resolveNlField(groupBy)}`);
    else if (!byIsTimeBucket) pipes.push("count");
  } else if (groupBy && /\b(?:events?|logs?|activity|hits|counts?|totals?|volume|breakdown|commands?|sessions?|connections?|requests?|queries|executions?|attempts?|detections?|alerts?|log[io]ns?|logons?|failures?|blocks?|denials?|downloads?|uploads?|changes?|accesses|traffic)\b/i.test(`${beforeBy} ${q.split(/\b(?:by|per|for\s+each)\b/i)[0]}`)) {
    // The thing counted is read from the question as asked as well: the topic
    // pass has already removed "logins" from `rest`, so "logins by country"
    // used to emit no grouping at all.
    pipes.push(`count by ${resolveNlField(groupBy)}`);
  }

  // The engine's span units: `m` is MINUTES here (bin's `M` is months — see
  // docs/EXQL_REFERENCE.md §15). Each span below was executed to confirm the
  // bucket width it produces: 1m→1, 1h→60, 1d→1440, 1w→10080, 30d→43200 minutes.
  if (/\b(?:timeline|chronolog|sequence\s+of\s+events|in\s+order)\b/i.test(q)) pipes.push("timeline");
  else if (/\b(?:over\s+time|trend|histogram|hourly|per\s+hour|by\s+hour|each\s+hour)\b/i.test(q)) pipes.push("timechart span=1h count");
  else if (/\b(?:daily|per\s+day|by\s+day|day\s+by\s+day|each\s+day)\b/i.test(q)) pipes.push("timechart span=1d count");
  // "by week" and "by month" reached neither branch, so a question that named a
  // bucket this code did not know produced no chart at all — and, before the
  // time-bucket guard above, a `count by sourceIp` in its place.
  else if (/\b(?:weekly|per\s+week|by\s+week|each\s+week|week\s+by\s+week)\b/i.test(q)) pipes.push("timechart span=1w count");
  else if (/\b(?:monthly|per\s+month|by\s+month|each\s+month|month\s+by\s+month)\b/i.test(q)) pipes.push("timechart span=30d count");
  else if (/\b(?:per\s+minute|by\s+minute|minute\s+by\s+minute|each\s+minute)\b/i.test(q)) pipes.push("timechart span=1m count");

  // ── The literal evidence found above, as its own filters. A hostname-shaped
  // token after "on" / "host" / "server" is the host; everything else is a
  // keyword, matched anywhere in the event (keywordLiteral). ──
  // The by-phrase is consumed only when an aggregation actually grouped by it:
  // "processes spawned by winword.exe" emits no pipe, and used to lose the
  // binary it named because the words after "by" were skipped regardless.
  const groupedBy = pipes.slice(aggStart).some((p) => /\bby\b/.test(p));
  const consumedByPipes = [topMatch?.[0], rareMatch?.[0], mostMatch?.[0], whichMatch?.[0], countByMatch?.[0], groupedBy ? afterBy : ""]
    .filter((s): s is string => typeof s === "string" && s.length > 0);
  for (const tok of literalTokens) {
    if (consumedByPipes.some((s) => s.includes(tok))) continue;
    if (base.some((b) => b.endsWith(`:${tok}`) || b.endsWith(`:${tok.toLowerCase()}`) || b === keywordLiteral(tok))) continue;
    base.push(not(tok, hostTokens.has(tok) ? `host:${tok}` : keywordLiteral(tok)));
  }

  // ── Keyword fallback: nothing structured was derived. ──
  const hasContent = lead !== null || pipes.length > 0 ||
    base.some((p) => !/^level=/.test(p));
  const parts: string[] = [];
  if (!hasContent) {
    // The time phrase is already the window; it is not a word to search for.
    const kw = keywordFromProse(extractTimeToken(trimmed).rest);
    // An OR of keywords beside other conditions is grouped: AND binds tighter
    // than OR in ExQL (server/exqlBoolean.ts), so `a OR b level=error` would
    // read `a OR (b AND level=error)`.
    if (kw) parts.push(/\sOR\s/.test(kw) && base.length > 0 ? `(${kw})` : kw);
  }
  if (lead) parts.unshift(lead);
  // Alerts and offenses carry no user column: their executor treats a filter
  // it cannot compile as no filter at all, so `alerts user:jdoe` would list
  // every alert. The name is matched in the alert's text instead.
  const ROW_SOURCES_WITHOUT_USER = new Set(["alerts", "offenses"]);
  parts.push(...(lead && ROW_SOURCES_WITHOUT_USER.has(lead)
    ? base.map((b) => b.replace(/^(NOT\s+)?user:(\S+)$/, (_m, n: string | undefined, u: string) => `${n ?? ""}${keywordLiteral(u)}`))
    : base));

  // ── Time: the question's own window, else the page's controls, else 24h. ──
  if (time.token) parts.push(time.token);
  else if (filters.startDate || filters.endDate) {
    if (filters.startDate) parts.push(`after ${filters.startDate}`);
    if (filters.endDate) parts.push(`before ${filters.endDate}`);
  } else if (filters.timeRange === "all") {
    // The explicit no-bound sentinel (L-102-01): inject nothing.
  } else if (filters.timeRange && filters.timeRange !== "custom") {
    parts.push(filters.timeRange.startsWith("last ") ? filters.timeRange : `last ${filters.timeRange}`);
  } else {
    parts.push("last 24h");
  }

  let exql = parts.join(" ").replace(/\s+/g, " ").trim();
  if (!exql) exql = "last 24h";
  if (pipes.length > 0) exql += " | " + pipes.join(" | ");
  return exql;
}
