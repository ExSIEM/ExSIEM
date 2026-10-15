/**
 * ExNorm — the ExSIEM normalized data model.
 *
 * WHAT THIS IS. One place that says which spellings mean the same field.
 * `ip_src`, `src_ip`, `srcip`, `SourceAddress`, `c-ip`, `client_ip`,
 * `remote_addr` and `sourceIp` are one thing: the connection's source
 * address, `source.ip`, stored in the `source_ip` column. Splunk calls the same
 * idea the Common Information Model (CIM) and Elastic calls it ECS; ExNorm is
 * ExSIEM's, and it is built on the ECS names the field catalog already uses
 * (server/dataFieldCatalog.ts) so nothing here invents a second vocabulary.
 *
 * WHY IT EXISTS. Before this module the product held at least seven separate
 * alias tables — the ExQL alias map, the ExQL base-segment allow-list, the
 * correlation engine's groupBy aliases and payload paths, the normalizer's
 * pick lists, the JSON fallback's key lists and the client's column twins —
 * and they did not agree with each other. Measured before this module was
 * written: of 58 spellings an analyst might plausibly type into a `where`
 * clause, 12 resolved and 46 were "unknown field", failing closed. A field
 * that has to be spelled the way one parser happened to emit it is not
 * normalized, whatever the catalog says.
 *
 * WHAT EACH ENTRY CARRIES.
 *   name     the canonical ECS dotted name; every one is a catalog field or a
 *            typed column of security_logs (the gate checks both).
 *   short    the CIM-style flat name analysts type: src_ip, dest_port, cmdline.
 *   column   the typed security_logs column, when the field has one. The short
 *            name and every alias route to it (indexed, pushed down to the
 *            historical tier); the dotted canonical name reads the normalized
 *            ECS document, as it always has.
 *   aliases  every other spelling that means this field. Matched after folding
 *            case and separators, so `IpSrc`, `ip-src` and `IP_SRC` are one
 *            alias. A spelling is listed only where it is UNAMBIGUOUS: `query`
 *            is not a DNS alias because databases use it too, `hash` is not a
 *            sha256 alias because it may be an md5, and `host` keeps its
 *            long-standing ExQL meaning.
 *   ingest   the exact raw-record keys server/logNormalizer.ts reads the field
 *            from, IN PRIORITY ORDER (first present key wins). Declared here so
 *            that adding a spelling in one place teaches ingest, search and
 *            the rule engine at once; the gate proves each one lands.
 *
 * CONSUMERS. server/exqlEngine.ts (search: where, base-segment key=value,
 * count by, validation), server/realtimePipeline.ts (rule conditions, groupBy,
 * uniqueField), server/logNormalizer.ts (ingest pick lists), the Data Fields
 * page (the model browser) and GET /api/exnorm. tests/exnorm-model.test.ts is
 * the gate: it resolves every spelling through the real engines and executes
 * every ingest key through the real normalizer.
 *
 * IMPORT-FREE ON PURPOSE. This is loaded by the client, by the server and by
 * the syslog worker threads, so it depends on nothing.
 *
 * #StumpIndustriesLLC;)
 */

export const EXNORM_NAME = "ExNorm";
export const EXNORM_VERSION = "1.0";

/** Same vocabulary as DATA_FIELD_DATA_TYPES in shared/schema.ts. */
export type ExNormType =
  | "string" | "integer" | "float" | "boolean" | "ip" | "datetime" | "duration" | "array" | "object";

/** The typed security_logs columns a field may live in (drizzle names). */
export type ExNormColumn =
  | "timestamp" | "source" | "level" | "category" | "message"
  | "sourceIp" | "destinationIp" | "port" | "protocol" | "action" | "user";

export interface ExNormModel {
  id: string;
  name: string;
  description: string;
  /** The Splunk CIM data model this corresponds to, where one exists. */
  cim?: string;
}

export interface ExNormField {
  /** Canonical ECS dotted name — a catalog field, or a typed column's own name. */
  name: string;
  /** CIM-style flat name analysts type. Unique across the model. */
  short: string;
  label: string;
  description: string;
  type: ExNormType;
  /** Models this field belongs to; the first is its home. */
  models: readonly string[];
  /** Typed security_logs column, when the field has one. */
  column?: ExNormColumn;
  /** Other spellings that mean this field (case- and separator-insensitive). */
  aliases: readonly string[];
  /** Raw-record keys the ingest normalizer reads, in priority order. */
  ingest?: readonly string[];
  /** Splunk CIM field name, where CIM names one. */
  cim?: string;
}

export const EXNORM_MODELS: readonly ExNormModel[] = [
  { id: "event", name: "Event", description: "What every event carries: when it happened, what produced it, the action and its outcome, the message and the log level.", cim: "Base fields" },
  { id: "network_traffic", name: "Network Traffic", description: "Connections between a source and a destination: addresses, ports, MACs, byte and packet counts, protocol and direction.", cim: "Network_Traffic" },
  { id: "authentication", name: "Authentication & Identity", description: "Who acted and on whose behalf: the account, its domain and id, the target account, the logon type.", cim: "Authentication" },
  { id: "endpoint", name: "Endpoint Process", description: "Process execution: name, path, pid, command line, the parent process and image hashes.", cim: "Endpoint.Processes" },
  { id: "file", name: "File", description: "Files and cloud objects: path, name, directory, extension, size and hashes.", cim: "Endpoint.Filesystem" },
  { id: "registry", name: "Windows Registry", description: "Registry keys, value names and the data written to them.", cim: "Endpoint.Registry" },
  { id: "web", name: "Web & HTTP", description: "HTTP requests and responses: method, status, referrer, the URL and its parts, the user agent.", cim: "Web" },
  { id: "dns", name: "DNS", description: "DNS questions and answers: the name and type queried, the response code and the answers returned.", cim: "Network_Resolution" },
  { id: "email", name: "Email", description: "Mail flow: sender, recipients, subject, message id and attachments.", cim: "Email" },
  { id: "host", name: "Host", description: "The machine an event is about: its name, id, operating system and addresses.", cim: "Endpoint / Inventory" },
  { id: "windows", name: "Windows Event Log", description: "The Windows event log envelope: event id, channel, provider, record id, activity id and the event data block.", cim: "Change / Authentication" },
  { id: "cloud", name: "Cloud", description: "Cloud provider context: provider, region, account, instance, service and project.", cim: "Cloud" },
  { id: "container", name: "Container", description: "Container identity: id, name, image and runtime.", cim: "Endpoint" },
  { id: "threat", name: "Threat & Detection", description: "The detection that fired and the technique it maps to: rule id, name and category, MITRE ATT&CK technique and tactic, vulnerability id and score.", cim: "Intrusion_Detection / Vulnerabilities" },
  { id: "database", name: "Database", description: "Database activity: the database, the statement and the engine.", cim: "Database" },
];

type Extra = {
  column?: ExNormColumn;
  aliases?: readonly string[];
  ingest?: readonly string[];
  cim?: string;
};

const f = (
  name: string,
  short: string,
  label: string,
  type: ExNormType,
  models: readonly string[],
  description: string,
  extra: Extra = {},
): ExNormField => ({
  name, short, label, type, models, description,
  column: extra.column,
  aliases: extra.aliases ?? [],
  ingest: extra.ingest,
  cim: extra.cim,
});

/**
 * The model. Ingest lists start with the exact spellings and order the
 * normalizer read before ExNorm existed — behaviour is unchanged by
 * construction for a record that carries any of those — and the spellings
 * after them are additions, appended so they never outrank an existing key.
 */
export const EXNORM_FIELDS: readonly ExNormField[] = [
  // ── Event ─────────────────────────────────────────────────────────────────
  f("@timestamp", "timestamp", "Timestamp", "datetime", ["event"],
    "When the event happened, as the source stated it.",
    { column: "timestamp", cim: "_time", aliases: ["_time", "time", "ts", "datetime", "event_time", "EventTime"] }),
  f("message", "message", "Message", "string", ["event"],
    "The human-readable event text.",
    { column: "message", cim: "_raw", aliases: ["msg", "log_message"] }),
  f("log.level", "level", "Log Level", "string", ["event"],
    "The severity level the source wrote: error, warning, info, debug.",
    { column: "level", cim: "severity", aliases: ["log_level", "loglevel", "severityText", "severity_label", "severity_name"] }),
  f("source", "source", "Log Source", "string", ["event"],
    "The product or device that emitted the event — sshd, Palo Alto Firewall, Windows Security.",
    { column: "source", cim: "sourcetype", aliases: ["log_source", "app_name", "appname", "product", "vendor"] }),
  f("category", "category", "Category", "string", ["event"],
    "ExSIEM's stable event bucket: authentication, firewall, endpoint, web, dns, …",
    { column: "category", aliases: ["cat", "log_category"] }),
  f("event.action", "action", "Action", "string", ["event", "network_traffic", "authentication"],
    "What the source did or observed: allow, block, login, process-created.",
    { column: "action", cim: "action",
      aliases: ["act", "event_action", "eventAction", "fw-action", "fw_action", "deviceAction"],
      // `status` is not here: nginx/Apache JSON `status:200` became the ACTION
      // and http.response.status_code stayed empty (XN7-01, 2026-10-14).
      ingest: ["action", "act", "fw-action", "event_action", "event.action", "outcome", "result", "disposition"] }),
  f("event.outcome", "outcome", "Outcome", "string", ["event", "authentication"],
    "Whether the action succeeded or failed, where the source says so explicitly.",
    { aliases: ["event_outcome", "eventOutcome"],
      ingest: ["outcome", "event.outcome", "event_outcome"] }),
  f("event.category", "event_category", "Event Category (ECS)", "array", ["event"],
    "The ECS category list inferred for the event: authentication, process, file, network, …",
    { aliases: ["eventCategory"] }),
  f("event.type", "event_type", "Event Type (ECS)", "array", ["event"],
    "The ECS type list inferred for the event: start, end, creation, denied, …",
    { aliases: ["eventType"] }),
  f("event.code", "event_code", "Event Code", "string", ["event", "windows"],
    "The source's identification code for the event.",
    // `signatureId` is CEF header field 5, deviceEventClassId — which the CEF
    // specification defines as the identifier for the event TYPE, stable across
    // wording changes, and which this entry's own `cim: signature_id` already
    // equates with this column. 38 corpus records state one (Snort/Suricata
    // SIDs, FMC's `1:58722`, F5 ASM support ids, FortiGate `00013`, and the
    // class names PAN-OS and Cortex XDR put in that slot) and it reached
    // neither this column nor rule.id on 35 of them.
    { cim: "signature_id", aliases: ["EventCode", "signature_id"],
      ingest: ["EventCode", "event_code", "event.code", "signatureId", "signature_id"] }),
  f("event.severity", "event_severity", "Event Severity (numeric)", "integer", ["event"],
    "The numeric severity the source assigned, on the source's own scale.",
    { cim: "severity_id", aliases: ["severity_id"],
      ingest: ["severity", "event.severity"] }),
  f("event.dataset", "dataset", "Dataset", "string", ["event"],
    "The dataset the event belongs to: windows.security, sysmon.process, aws.cloudtrail.",
    { aliases: ["event_dataset", "eventDataset"] }),
  f("event.module", "module", "Module", "string", ["event"],
    "The integration or module that produced the event.",
    { aliases: ["event_module", "eventModule"] }),
  f("event.provider", "provider", "Provider", "string", ["event", "windows"],
    "The provider that wrote the event: a Windows event provider, a cloud service.",
    { aliases: ["event_provider", "eventProvider"],
      ingest: ["ProviderName", "provider_name", "winlog.provider_name", "event.provider"] }),
  f("event.duration", "duration", "Duration", "duration", ["event"],
    "How long the activity the event describes lasted.",
    { cim: "duration", aliases: ["event_duration", "elapsed"],
      ingest: ["duration", "event.duration"] }),
  f("log.syslog.facility.name", "facility", "Syslog Facility", "string", ["event"],
    "The syslog facility keyword: auth, daemon, local0.",
    { aliases: ["syslog_facility", "facility_name"],
      ingest: ["syslog.facility.name", "facility", "log.syslog.facility.name"] }),
  f("log.syslog.severity.name", "syslog_severity", "Syslog Severity", "string", ["event"],
    "The syslog severity keyword: err, warning, notice, info.",
    { aliases: ["syslog_severity_name"],
      ingest: ["syslog.severity.name", "syslog_severity", "log.syslog.severity.name"] }),
  f("log.syslog.priority", "syslog_priority", "Syslog Priority", "integer", ["event"],
    "The syslog PRI value.",
    { aliases: ["pri", "syslog_pri"],
      ingest: ["syslog.priority", "priority", "log.syslog.priority"] }),
  f("tags", "tags", "Tags", "array", ["event"],
    "Keywords attached to the event.", {}),
  f("labels", "labels", "Labels", "object", ["event"],
    "Vendor key=value pairs the parser matched but did not lift into a first-class field. Query one with labels.<key>.", {}),

  // ── Network Traffic ───────────────────────────────────────────────────────
  f("source.ip", "src_ip", "Source IP", "ip", ["network_traffic", "authentication", "web", "dns"],
    "The address the connection or request came from.",
    { column: "sourceIp", cim: "src_ip",
      aliases: ["src", "srcip", "source_ip", "sourceIp", "ip_src", "SourceAddress", "source_address", "sourceAddress",
        "SourceIP", "sourceIPAddress", "c-ip", "c_ip", "client_ip", "clientip", "clientIp", "ClientIP",
        "remote_ip", "remoteIp", "remote_addr", "remote_address", "remoteAddress", "caller_ip", "callerIp", "ip"],
      // `host.ip` was in this list for years and is not any more (XN-001): an
      // ECS record's host.ip is the asset's own address, and filing it here
      // made an endpoint look like the remote peer of its own events.
      // IpAddress is Windows Security's spelling on 4624/4625/4648/4776 — the
      // most common Windows source-address key, and until 2026-10-14 it landed
      // only through the text parser; SourceIp is Sysmon 3; id.orig_h is Zeek.
      ingest: ["src", "src_ip", "srcip", "source_ip", "sourceIp", "c-ip", "remote_addr",
        "ip_src", "SourceIP", "sourceIPAddress", "SourceAddress", "sourceAddress", "client_ip", "clientIp", "ClientIP",
        "remote_ip", "remoteIp", "caller_ip", "callerIp", "IpAddress", "SourceIp", "id.orig_h", "ip", "source.ip"] }),
  f("source.port", "src_port", "Source Port", "integer", ["network_traffic"],
    "The port the connection came from.",
    { cim: "src_port",
      aliases: ["srcport", "source_port", "sourcePort", "sport", "spt", "s_port", "client_port", "c-port", "c_port", "port_src", "ipport", "IpPort"],
      ingest: ["spt", "src_port", "source_port", "sourcePort", "c-port", "srcport", "sport", "s_port", "client_port", "port_src",
        "IpPort", "SourcePort", "id.orig_p", "source.port"] }),
  f("source.mac", "src_mac", "Source MAC", "string", ["network_traffic"],
    "The MAC address of the source.",
    { cim: "src_mac", aliases: ["source_mac", "sourceMac", "smac", "mac"],
      ingest: ["src_mac", "source_mac", "mac", "smac", "sourceMac", "SourceMAC", "source.mac"] }),
  // `src_host` is deliberately absent: ExQL has always read it as the log SOURCE
  // column (the device), and the model does not change a spelling's meaning.
  f("source.domain", "src_hostname", "Source Hostname", "string", ["network_traffic"],
    "The hostname of the source, when the record names one.",
    { aliases: ["source_hostname", "sourceHostName", "shost", "src_domain", "source_domain", "sourceDomain", "WorkstationName"],
      ingest: ["src_hostname", "source_hostname", "shost", "sourceHostName", "src_domain", "source_domain",
        "WorkstationName", "SourceHostname", "source.domain"] }),
  f("source.bytes", "bytes_out", "Bytes Out", "integer", ["network_traffic"],
    "Bytes sent from the source to the destination.",
    { cim: "bytes_out", aliases: ["src_bytes", "sent_bytes", "sentbyte", "bytes_sent", "out-bytes", "out_bytes", "sourceBytes"],
      ingest: ["sent_bytes", "src_bytes", "bytes_out", "out-bytes", "sentbyte", "bytes_sent", "source_bytes", "sourceBytes", "out_bytes", "orig_bytes", "source.bytes"] }),
  f("source.geo.country_iso_code", "src_country", "Source Country", "string", ["network_traffic"],
    "The ISO country code of the source address's geolocation.",
    { cim: "src_country", aliases: ["source_country", "srccountry", "src_country_code", "sourceCountry"] }),
  f("destination.ip", "dest_ip", "Destination IP", "ip", ["network_traffic", "web", "dns"],
    "The address the connection or request went to.",
    { column: "destinationIp", cim: "dest_ip",
      aliases: ["dst", "dest", "dst_ip", "dstip", "destip", "destination_ip", "destinationIp", "destIp", "dstIp", "ip_dst", "d_ip",
        "DestinationAddress", "destination_address", "destinationAddress", "DestinationIP", "server_ip", "serverIp", "target_ip", "targetIp"],
      ingest: ["dst", "dst_ip", "dstip", "destination_ip", "destinationIp", "dest_ip", "destIp",
        "ip_dst", "dstIp", "DestinationIP", "destinationAddress", "DestinationAddress", "target_ip", "server_ip", "d_ip",
        "DestinationIp", "id.resp_h", "destination.ip"] }),
  f("destination.port", "dest_port", "Destination Port", "integer", ["network_traffic", "web"],
    "The port the connection went to.",
    { column: "port", cim: "dest_port",
      // `ipport` is not here: Windows 4624's IpPort is the logon's SOURCE port
      // (XN7-07). `s-port` (IIS server port) is not read: it folds to `sport`,
      // a source-port alias, so ingest and search named opposite ends (XN7-02).
      aliases: ["port", "dst_port", "dstport", "dport", "dpt", "destination_port", "destinationPort", "DestinationPort", "destport",
        "d_port", "server_port", "port_dst"],
      ingest: ["dpt", "dst_port", "destination_port", "destinationPort", "dstport", "dport", "dest_port", "destport",
        "server_port", "d_port", "port_dst", "DestinationPort", "id.resp_p", "port", "destination.port"] }),
  f("destination.mac", "dest_mac", "Destination MAC", "string", ["network_traffic"],
    "The MAC address of the destination.",
    { cim: "dest_mac", aliases: ["dst_mac", "destination_mac", "destinationMac", "dmac"],
      ingest: ["dst_mac", "destination_mac", "dmac", "dest_mac", "destinationMac", "destination.mac"] }),
  f("destination.domain", "dest_host", "Destination Hostname", "string", ["network_traffic", "web"],
    "The hostname of the destination, when the record names one.",
    { cim: "dest_host",
      aliases: ["dst_host", "dst_hostname", "dest_hostname", "destination_hostname", "destinationHostName", "dhost",
        "dst_domain", "destination_domain", "destinationDomain"],
      ingest: ["dst_hostname", "destination_hostname", "dhost", "destinationHostName", "dst_host", "dest_host",
        "dst_domain", "destination_domain", "destinationHost", "DestinationHostname", "destination.domain"] }),
  f("destination.bytes", "bytes_in", "Bytes In", "integer", ["network_traffic"],
    "Bytes sent from the destination back to the source.",
    { cim: "bytes_in", aliases: ["dst_bytes", "dest_bytes", "rcvd_bytes", "rcvdbyte", "bytes_received", "in-bytes", "in_bytes", "destinationBytes"],
      ingest: ["rcvd_bytes", "dst_bytes", "bytes_in", "in-bytes", "rcvdbyte", "bytes_received", "dest_bytes", "destination_bytes", "destinationBytes", "resp_bytes", "destination.bytes"] }),
  f("destination.geo.country_iso_code", "dest_country", "Destination Country", "string", ["network_traffic"],
    "The ISO country code of the destination address's geolocation.",
    { cim: "dest_country", aliases: ["destination_country", "dstcountry", "dst_country", "destinationCountry"] }),
  f("network.protocol", "protocol", "Protocol", "string", ["network_traffic", "web", "dns"],
    "The protocol of the connection as the source named it: tcp, udp, icmp, http, dns.",
    { column: "protocol", cim: "protocol", aliases: ["proto", "ip_proto", "ipproto", "network_protocol"],
      // `transport` reads network.transport (XN7-04): `{transport: udp, proto: dns}`
      // used to lose the transport and keep dns as the protocol.
      ingest: ["proto", "protocol", "ip_proto", "ipproto", "network.protocol"] }),
  f("network.transport", "transport", "Transport", "string", ["network_traffic"],
    "The transport-layer protocol: tcp, udp.",
    { cim: "transport", aliases: ["l4_proto", "network_transport"],
      ingest: ["transport", "l4_proto", "network_transport", "network.transport"] }),
  f("network.direction", "direction", "Direction", "string", ["network_traffic"],
    "Which way the connection went: inbound, outbound, internal, external.",
    { cim: "direction", aliases: ["network_direction", "flow_direction", "dir"],
      ingest: ["direction", "network.direction", "dir"] }),
  f("network.bytes", "bytes", "Total Bytes", "integer", ["network_traffic"],
    "Bytes in both directions.",
    { cim: "bytes", aliases: ["total_bytes", "network_bytes"],
      ingest: ["bytes", "network.bytes", "total_bytes"] }),
  f("network.packets", "packets", "Total Packets", "integer", ["network_traffic"],
    "Packets in both directions.",
    { cim: "packets", aliases: ["total_packets", "network_packets", "pkts"],
      ingest: ["packets", "network.packets", "pkts"] }),
  f("network.community_id", "community_id", "Community ID", "string", ["network_traffic"],
    "The Community ID flow hash, for joining the same flow across sensors.",
    { aliases: ["communityId"],
      ingest: ["community_id", "network.community_id", "communityId"] }),
  f("network.vlan.id", "vlan_id", "VLAN ID", "string", ["network_traffic"],
    "The VLAN the traffic was seen on.",
    { cim: "vlan", aliases: ["vlan", "vlanId"],
      ingest: ["vlan_id", "vlan.id", "vlanId", "network.vlan.id"] }),
  f("network.interface.name", "interface", "Interface", "string", ["network_traffic"],
    "The interface the traffic was seen on.",
    { aliases: ["iface", "ifname", "interface_name"],
      ingest: ["interface", "iface", "network.interface.name", "ifname", "interface_name"] }),

  // ── Authentication & Identity ─────────────────────────────────────────────
  f("user.name", "user", "User", "string", ["authentication", "event", "endpoint", "file"],
    "The account the event is about — on a Windows logon, the account that logged on.",
    { column: "user", cim: "user",
      aliases: ["username", "user_name", "userName", "uname", "account", "account_name", "accountName", "AccountName",
        "SubjectUserName", "subject_user_name", "suser", "sourceUserName", "src_user", "usr", "principal",
        "upn", "user_principal_name", "userPrincipalName"],
      // `uid` is not here: Zeek's uid is the connection id and auditd's is a
      // number (XN7-01). A Zeek conn record used to put "CAcJw21BWUiB8dlaKb" in
      // the user column.
      ingest: ["user", "username", "userName", "user_name", "SubjectUserName", "TargetUserName", "account", "auth_user", "cs-username",
        "Username", "UserName", "User", "account_name", "accountName", "suser", "sourceUserName", "src_user", "usr", "principal",
        "upn", "user_principal_name", "userPrincipalName",
        // THE ACTOR FAMILY GOES LAST, and the position is the whole point. Google
        // Workspace, Okta and Dropbox name the person in an `actor` object and
        // nowhere else, so these three have to be read — but a record carrying an
        // EXPLICIT user field as well must still prefer that, or a document with both
        // changes meaning. They were last when added for that reason, and the ExNorm
        // refactor moved them to the middle of this list, ahead of `userPrincipalName`
        // among others. Gate 906 is what caught it.
        "user.name",
        "actor.email", "actor.alternateId", "actor.user.email"] }),
  f("user.domain", "user_domain", "User Domain", "string", ["authentication"],
    "The directory domain of the account.",
    { cim: "user_domain", aliases: ["UserDomain", "userDomain", "account_domain", "logon_domain"],
      // `domain` is not here: a proxy's or resolver's destination domain is
      // not the account's directory (XN7-01). SubjectDomainName is the Windows
      // subject's domain, read when the subject is the user (see logNormalizer).
      ingest: ["UserDomain", "user_domain", "userDomain", "account_domain", "logon_domain", "SubjectDomainName", "user.domain"] }),
  f("user.id", "user_sid", "User SID / ID", "string", ["authentication"],
    "The unique identifier of the account — a Windows SID, a directory object id.",
    { aliases: ["SubjectUserSid", "userSid"],
      ingest: ["SubjectUserSid", "user_sid", "userSid", "user.id"] }),
  f("user.email", "user_email", "User Email", "string", ["authentication"],
    "The email address of the account.",
    { aliases: ["userEmail", "UserEmail", "actor_email"] }),
  f("user.target.name", "target_user", "Target User", "string", ["authentication"],
    "The account that was acted upon — created, modified, or logged into.",
    { cim: "dest_user",
      aliases: ["TargetUserName", "targetUser", "target_user_name", "dest_user", "duser", "destinationUserName", "target_account"],
      ingest: ["TargetUserName", "target_user", "targetUser", "duser", "destinationUserName", "dest_user", "user.target.name"] }),
  f("user.target.domain", "target_domain", "Target User Domain", "string", ["authentication"],
    "The directory domain of the target account.",
    { aliases: ["TargetDomainName", "target_user_domain"],
      ingest: ["TargetDomainName", "target_domain", "targetDomain", "user.target.domain"] }),
  f("user.effective.name", "effective_user", "Effective User", "string", ["authentication"],
    "The account whose privileges were used, when it differs from the actor.",
    { aliases: ["subject_user", "effective_user_name", "effectiveUser"] }),
  f("winlog.logon_type", "logon_type", "Logon Type", "integer", ["authentication", "windows"],
    "The Windows logon type number: 2 interactive, 3 network, 10 remote interactive.",
    { aliases: ["LogonType", "logonType", "logontype", "logon_type_id"],
      ingest: ["LogonType", "logon_type", "logontype", "winlog.logon_type"] }),
  f("winlog.logon_type_name", "logon_type_name", "Logon Type Name", "string", ["authentication", "windows"],
    "The logon type spelled out: Interactive, Network, RemoteInteractive.",
    { aliases: ["LogonTypeName", "logonTypeName"] }),

  // ── Endpoint Process ──────────────────────────────────────────────────────
  f("process.name", "process_name", "Process Name", "string", ["endpoint"],
    "The process the event is about.",
    { cim: "process_name",
      // Image / NewProcessName are PATHS and read process.executable (XN7-06):
      // Sysmon's Image stored "C:\\…\\powershell.exe" as the NAME, so
      // `process_name = powershell.exe` missed every Sysmon record. A path
      // arriving under any of these keys still lands: the normalizer files it as
      // the executable and takes the basename as the name (ECS).
      aliases: ["proc_name", "processName", "ProcessName", "process", "proc"],
      ingest: ["process", "proc", "proc_name", "process_name", "ProcessName", "processName", "process.name"] }),
  f("process.executable", "process_path", "Process Path", "string", ["endpoint"],
    "The full path of the process image.",
    { cim: "process_path", aliases: ["exe", "executable", "process_exe", "image_path", "ImagePath", "process_executable", "Image", "NewProcessName"],
      // ServiceFileName is a Windows 7045 service's binary; ImagePath the same
      // on a service registration. A lower-case Docker `image` is not read: it
      // names a container image, not a binary.
      ingest: ["Image", "NewProcessName", "ImagePath", "ServiceFileName", "exe", "executable", "process_exe", "process_path",
        "image_path", "process_executable", "process.executable"] }),
  f("process.pid", "pid", "Process ID", "integer", ["endpoint"],
    "The process id.",
    { cim: "process_id", aliases: ["process_id", "ProcessId", "processId", "NewProcessId", "process_pid"],
      ingest: ["pid", "ProcessId", "process_id", "processId", "NewProcessId", "process.pid"] }),
  f("process.command_line", "cmdline", "Command Line", "string", ["endpoint"],
    "The full command line the process was started with.",
    { cim: "process",
      aliases: ["command_line", "CommandLine", "commandLine", "ProcessCommandLine", "cmd_line", "process_command_line"],
      ingest: ["CommandLine", "ProcessCommandLine", "cmdline", "command_line", "args", "commandLine", "cmd_line", "process.command_line"] }),
  f("process.working_directory", "cwd", "Working Directory", "string", ["endpoint"],
    "The directory the process was started in.",
    { aliases: ["working_directory", "CurrentDirectory", "current_directory", "workingDirectory"],
      ingest: ["CurrentDirectory", "cwd", "working_directory", "current_directory", "process.working_directory"] }),
  f("process.parent.name", "parent_process", "Parent Process", "string", ["endpoint"],
    "The process that started this one.",
    { cim: "parent_process_name",
      aliases: ["ParentProcessName", "parentProcess", "parent_process_name", "parent_name"],
      ingest: ["ParentProcessName", "parent_process", "parentProcess", "parent_process_name", "process.parent.name"] }),
  f("process.parent.executable", "parent_process_path", "Parent Process Path", "string", ["endpoint"],
    "The full path of the parent process image.",
    { aliases: ["ParentImage", "parentImage", "parent_image", "parent_exe", "parent_executable", "parent_process_exe"],
      ingest: ["ParentImage", "parentImage", "parent_image", "parent_exe", "parent_executable", "process.parent.executable"] }),
  f("process.parent.pid", "ppid", "Parent Process ID", "integer", ["endpoint"],
    "The parent process id.",
    { cim: "parent_process_id", aliases: ["parent_pid", "ParentProcessId", "parentProcessId", "parent_process_id"],
      ingest: ["ppid", "ParentProcessId", "parent_pid", "parent_process_id", "process.parent.pid"] }),
  f("process.parent.command_line", "parent_cmdline", "Parent Command Line", "string", ["endpoint"],
    "The command line of the parent process.",
    { aliases: ["ParentCommandLine", "parent_command_line", "parentCommandLine"],
      ingest: ["ParentCommandLine", "parent_command_line", "parentCommandLine", "process.parent.command_line"] }),
  // Hashes (XN-004, then EXSIEM-106-004). An explicit `process.hash.*` key is
  // read here and only here; an explicit `file.hash.*` key only under file.*.
  //
  // A BARE spelling — `sha256`, `md5`, `SHA256` — used to be on BOTH lists, on
  // the reasoning that it "names the image that was executed, which is both the
  // process and a file on disk". That is true of a process-execution record and
  // false of every other record that names a process: a file-create row carries
  // the acting process AND the created file's hash, so `{ sha256,
  // TargetFilename, Image }` stated that Image's process has the dropped file's
  // hash — a process that did not run, in the column every reputation lookup
  // and intel join reads.
  //
  // A bare hash is unscoped evidence, so it reads into file.hash.* only. The
  // process column takes a key that NAMES the process, and nothing else; the
  // one bare form that can still reach it is Sysmon's `Hashes=`, which
  // server/logNormalizer.ts promotes only on a row that states what ran (see
  // resolveHash). Raw log LINES get the same rule from _rawHashFields in
  // server/parsers/common.ts.
  f("process.hash.sha256", "process_sha256", "Process SHA-256", "string", ["endpoint"],
    "The SHA-256 of the process image.",
    { cim: "process_hash", aliases: ["process_hash_sha256", "image_sha256", "processHashSha256"],
      ingest: ["process.hash.sha256", "process_hash_sha256", "processHashSha256", "image_sha256"] }),
  f("process.hash.md5", "process_md5", "Process MD5", "string", ["endpoint"],
    "The MD5 of the process image.",
    { aliases: ["process_hash_md5", "image_md5"],
      ingest: ["process.hash.md5", "process_hash_md5", "image_md5"] }),
  f("process.hash.sha1", "process_sha1", "Process SHA-1", "string", ["endpoint"],
    "The SHA-1 of the process image.",
    { aliases: ["process_hash_sha1", "image_sha1"],
      ingest: ["process.hash.sha1", "process_hash_sha1", "image_sha1"] }),

  // ── File ──────────────────────────────────────────────────────────────────
  f("file.path", "file_path", "File Path", "string", ["file"],
    "The full path of the file, or the key of a cloud storage object.",
    { cim: "file_path",
      aliases: ["filePath", "FilePath", "TargetFilename", "target_filename", "full_path",
        "object_key", "objectKey", "object_name", "objectName", "blob_name", "blobName", "resource_name"],
      ingest: ["file", "filename", "TargetFilename", "file_path", "ObjectName", "file.path",
        "object_key", "objectKey", "object_name", "objectName", "blob_name", "blobName", "resource_name", "resourceName",
        "filePath", "FilePath", "target_filename", "full_path"] }),
  f("file.name", "file_name", "File Name", "string", ["file"],
    "The file's name without its directory.",
    { cim: "file_name", aliases: ["filename", "fileName", "FileName", "basename"] }),
  f("file.directory", "file_dir", "File Directory", "string", ["file"],
    "The directory the file is in.",
    { aliases: ["directory", "file_directory", "dirname"] }),
  f("file.extension", "file_ext", "File Extension", "string", ["file"],
    "The file's extension, without the dot.",
    { aliases: ["extension", "file_extension", "ext"] }),
  f("file.size", "file_size", "File Size", "integer", ["file"],
    "The file's size in bytes.",
    { cim: "file_size", aliases: ["filesize", "fileSize", "size"],
      ingest: ["file_size", "filesize", "fileSize", "file.size"] }),
  f("file.hash.sha256", "sha256", "SHA-256", "string", ["file", "endpoint"],
    "The SHA-256 hash of the file or image the event names.",
    { cim: "file_hash",
      aliases: ["sha256_hash", "hash_sha256", "file_hash", "file_sha256", "SHA256", "sha256sum"],
      ingest: ["file.hash.sha256", "sha256", "sha256_hash", "hash_sha256", "SHA256", "sha256sum"] }),
  f("file.hash.md5", "md5", "MD5", "string", ["file", "endpoint"],
    "The MD5 hash of the file or image the event names.",
    { aliases: ["md5_hash", "hash_md5", "file_md5", "MD5"],
      ingest: ["file.hash.md5", "md5", "md5_hash", "MD5", "hash_md5"] }),
  f("file.hash.sha1", "sha1", "SHA-1", "string", ["file", "endpoint"],
    "The SHA-1 hash of the file or image the event names.",
    { aliases: ["sha1_hash", "hash_sha1", "file_sha1", "SHA1"],
      ingest: ["file.hash.sha1", "sha1", "SHA1", "sha1_hash", "hash_sha1"] }),
  f("file.owner", "file_owner", "File Owner", "string", ["file"],
    "The account that owns the file.",
    { aliases: ["FileOwner", "fileOwner"] }),

  // ── Windows Registry ──────────────────────────────────────────────────────
  f("registry.key", "registry_key", "Registry Key", "string", ["registry"],
    "The registry key the event touched.",
    { cim: "registry_key_name",
      aliases: ["reg_key", "regkey", "TargetObject", "registryKey", "RegistryKey", "key_path"],
      ingest: ["TargetObject", "registry.key", "reg_key", "registry_key", "RegistryKey", "registryKey"] }),
  f("registry.path", "registry_path", "Registry Path", "string", ["registry"],
    "The full registry path including hive and value name.",
    { cim: "registry_path", aliases: ["reg_path", "registryPath"] }),
  f("registry.hive", "registry_hive", "Registry Hive", "string", ["registry"],
    "The hive: HKLM, HKCU, HKU.",
    { cim: "registry_hive", aliases: ["hive", "reg_hive"] }),
  f("registry.value", "registry_value", "Registry Value Name", "string", ["registry"],
    "The name of the value that was set.",
    { cim: "registry_value_name", aliases: ["reg_value_name", "value_name", "registryValueName", "RegistryValueName"],
      // `EventType` is not here: Sysmon 13's EventType=SetValue is the operation,
      // and the spelling resolves to event.type at search (XN7-01).
      ingest: ["registry.value", "registry_value_name", "ValueName"] }),
  f("registry.data.strings", "registry_data", "Registry Value Data", "array", ["registry"],
    "The data written to the value.",
    { cim: "registry_value_data", aliases: ["reg_data", "Details", "registry_value_data", "registryData"],
      ingest: ["Details", "registry.data", "reg_value", "registry_data", "reg_data", "registry.data.strings"] }),

  // ── Web & HTTP ────────────────────────────────────────────────────────────
  f("http.request.method", "http_method", "HTTP Method", "string", ["web"],
    "The request method: GET, POST, PUT.",
    { cim: "http_method",
      aliases: ["method", "request_method", "requestMethod", "httpMethod", "cs-method", "cs_method"],
      ingest: ["cs-method", "request_method", "http.request.method", "method", "http_method", "httpMethod", "requestMethod"] }),
  f("http.response.status_code", "status_code", "HTTP Status", "integer", ["web"],
    "The response status code.",
    { cim: "status",
      aliases: ["http_status", "httpStatus", "http_status_code", "statusCode", "response_code", "response_status", "sc-status", "sc_status"],
      ingest: ["sc-status", "status_code", "response_code", "http.response.status_code", "http_status", "httpStatus", "statusCode", "http_status_code", "sc_status"] }),
  f("http.request.referrer", "referrer", "Referrer", "string", ["web"],
    "The Referer header of the request.",
    // `cs(Referer)` and `cs(User-Agent)` stay INGEST keys (IIS writes them) but are
    // no longer aliases: no grammar reads a parenthesised field, so they counted
    // as spellings an analyst could type and could not be typed anywhere.
    { cim: "http_referrer", aliases: ["referer", "http_referer", "http_referrer", "request_referrer", "cs_referer"],
      ingest: ["referer", "referrer", "http_referer", "http_referrer", "cs(Referer)", "http.request.referrer"] }),
  f("url.original", "url", "URL", "string", ["web"],
    "The URL as it appeared in the event.",
    { cim: "url",
      aliases: ["uri", "request_uri", "request_url", "requestUrl", "url_original", "cs-uri-stem", "cs_uri_stem"],
      // `http.request.referrer` used to be a fallback here (XN-003); a referring
      // page is not the requested resource, so it reads only as the referrer.
      // ECS `url.full` is the same URL in absolute form; reading it here is what
      // lets a nested { url: { full } } land, and resolveUrl derives url.full
      // from it as it does for any absolute original.
      // `path` is not here: Wazuh, osquery and auditd file paths were becoming URLs (XN7-01).
      ingest: ["url", "cs-uri-stem", "request_uri", "requestURI", "uri", "request_url", "requestUrl", "url.original", "url.full"] }),
  f("url.full", "url_full", "Full URL", "string", ["web"],
    "The absolute URL, when the event carried one.",
    { aliases: ["full_url", "absolute_url"] }),
  f("url.domain", "url_domain", "URL Host", "string", ["web"],
    "The host part of the URL.",
    { cim: "url_domain", aliases: ["url_host", "http_host", "request_host", "urlDomain"] }),
  f("url.path", "url_path", "URL Path", "string", ["web"],
    "The path part of the URL.",
    { cim: "uri_path", aliases: ["uri_path", "request_path", "urlPath"] }),
  f("url.query", "url_query", "URL Query", "string", ["web"],
    "The query string of the URL.",
    { cim: "uri_query", aliases: ["query_string", "queryString", "uri_query", "cs-uri-query", "cs_uri_query"] }),
  f("url.scheme", "url_scheme", "URL Scheme", "string", ["web"],
    "The scheme of the URL: http, https.",
    { aliases: ["scheme"] }),
  f("url.port", "url_port", "URL Port", "integer", ["web"],
    "The port named in the URL.", {}),
  f("user_agent.original", "user_agent", "User Agent", "string", ["web"],
    "The User-Agent header of the request.",
    { cim: "http_user_agent",
      aliases: ["useragent", "userAgent", "UserAgent", "User-Agent", "http_user_agent", "cs_user_agent", "ua"],
      ingest: ["cs(User-Agent)", "user_agent", "http_user_agent", "useragent", "userAgent", "UserAgent", "User-Agent", "user_agent.original"] }),

  // ── DNS ───────────────────────────────────────────────────────────────────
  f("dns.question.name", "dns_query", "DNS Query", "string", ["dns"],
    "The name that was looked up.",
    { cim: "query",
      aliases: ["qname", "query_name", "queryName", "dns_question_name", "dns_name", "rrname", "dnsQuery"],
      // A bare `query` is NOT listed (XN-002): Zeek and dnsmasq use it for the
      // question, database audit logs for the statement. server/logNormalizer.ts
      // reads it only when the record itself says which — see resolveBareQuery.
      ingest: ["dns.question.name", "qname", "dns_query", "query_name", "queryName", "QueryName", "rrname", "dns_name"] }),
  f("dns.question.type", "dns_query_type", "DNS Query Type", "string", ["dns"],
    "The record type asked for: A, AAAA, TXT, MX.",
    { cim: "query_type", aliases: ["qtype", "query_type", "queryType", "record_type", "rrtype"],
      // `qtype_name` is Zeek's own spelling for the PRESENTATION name: its
      // dns.log carries `qtype` as the numeric code point and `qtype_name` as
      // the name, and this list read only the number — which the RR-type
      // registry refuses, so every Zeek DNS record had an empty query type
      // while two of the shipped parsers built their message text out of that
      // very key. The read site takes the first spelling the registry knows,
      // so the number no longer shadows the name.
      ingest: ["qtype_name", "query_type_name", "qtype", "query_type", "dns.question.type", "rrtype", "record_type"] }),
  f("dns.response_code", "dns_rcode", "DNS Response Code", "string", ["dns"],
    "The response code: NOERROR, NXDOMAIN, SERVFAIL.",
    { cim: "reply_code", aliases: ["rcode", "dns_response_code", "reply_code"],
      // `rcode_name` is Zeek's spelling for the presentation name, beside a
      // numeric `rcode` — the same pair as the query type above, and this list
      // read only the number.
      ingest: ["rcode_name", "rcode", "dns.response_code", "dns_rcode"] }),

  // ── Email ─────────────────────────────────────────────────────────────────
  f("email.from.address", "email_from", "From", "array", ["email"],
    "The sender address.",
    // bare `from`/`to` are not spellings: Palo Alto zones and Docker's image
    // field use them, and `from: trust` was a sender address (XN7-01).
    { cim: "src_user", aliases: ["sender", "mail_from", "from_address", "sender_address", "emailFrom"],
      ingest: ["email.from", "sender", "mail_from", "from_address", "sender_address", "email.from.address"] }),
  f("email.to.address", "email_to", "To", "array", ["email"],
    "The recipient addresses.",
    { cim: "recipient", aliases: ["recipient", "recipients", "rcpt", "mail_to", "to_address", "emailTo"],
      ingest: ["email.to", "recipient", "rcpt", "mail_to", "to_address", "recipients", "email.to.address"] }),
  f("email.subject", "subject", "Subject", "string", ["email"],
    "The subject line.",
    { cim: "subject", aliases: ["email_subject", "mail_subject"],
      ingest: ["email.subject", "subject", "email_subject", "mail_subject"] }),
  f("email.message_id", "message_id", "Message ID", "string", ["email"],
    "The Message-ID header.",
    { cim: "message_id", aliases: ["messageId", "email_message_id"],
      // `message_id` is not here: Cisco ASA's syslog message id arrives under it (XN7-08).
      ingest: ["email.message_id", "messageId"] }),
  f("email.attachments.file.name", "attachment_name", "Attachment Name", "array", ["email"],
    "The name of an attached file.",
    { cim: "file_name", aliases: ["attachment", "attachments", "attachment_file_name"] }),

  // ── Host ──────────────────────────────────────────────────────────────────
  f("host.name", "computer_name", "Host Name", "string", ["host", "endpoint", "windows"],
    "The machine the event is about. (`hostname` and `host` keep their long-standing ExQL meaning, a search over source and message; these spellings read the normalized document.)",
    { cim: "dvc",
      aliases: ["ComputerName", "computerName", "computer", "machine_name", "MachineName", "machineName",
        "dvchost", "devname", "device_name", "deviceName", "dvc", "endpoint_name"],
      ingest: ["host.name", "hostname", "host", "ComputerName", "host_name", "HostName", "Hostname", "hostName",
        "computer_name", "computerName", "computer", "Computer", "machine_name", "MachineName", "machineName", "dvchost", "devname"] }),
  f("host.id", "host_id", "Host ID", "string", ["host"],
    "The unique id of the machine: an agent id, a machine id, a cloud instance's host id.",
    { aliases: ["hostId", "machine_id", "machineId"],
      ingest: ["host.id", "host_id", "hostId", "machine_id"] }),
  f("host.ip", "host_ip", "Host IP", "array", ["host"],
    "The machine's own addresses — the asset, not the peer of a connection.",
    { cim: "dvc_ip", aliases: ["hostIp", "host_ip_address", "asset_ip"],
      // An ECS list stays a list: two addresses in, two addresses stored.
      ingest: ["host.ip", "host_ip", "hostIp"] }),
  f("host.os.name", "os_name", "Operating System", "string", ["host"],
    "The operating system name.",
    { aliases: ["osName", "OSName", "operating_system", "host_os"],
      ingest: ["host.os.name", "os_name", "osName", "operating_system", "OSName"] }),

  // ── Windows Event Log ─────────────────────────────────────────────────────
  f("winlog.event_id", "event_id", "Windows Event ID", "integer", ["windows", "authentication"],
    "The Windows event id: 4624, 4625, 4688, Sysmon 1.",
    { aliases: ["EventID", "eventId", "eventid", "EventId", "win_event_id", "windows_event_id"],
      ingest: ["EventID", "event_id", "EventCode", "event_code", "event.code", "winlog.event_id", "eventid", "EventId", "eventId"] }),
  f("winlog.channel", "channel", "Channel", "string", ["windows"],
    "The event log channel: Security, System, Microsoft-Windows-Sysmon/Operational.",
    { aliases: ["log_channel", "Channel", "winlog_channel", "LogName", "log_name"],
      ingest: ["Channel", "channel", "winlog.channel", "LogName", "log_name"] }),
  f("winlog.provider_name", "provider_name", "Provider Name", "string", ["windows"],
    "The event provider: Microsoft-Windows-Security-Auditing.",
    { aliases: ["ProviderName", "SourceName", "winlog_provider"] }),
  f("winlog.record_id", "record_id", "Record ID", "integer", ["windows"],
    "The event record number.",
    { aliases: ["RecordId", "RecordNumber", "record_number"],
      ingest: ["RecordId", "record_id", "winlog.record_id", "RecordNumber"] }),
  f("winlog.activity_id", "activity_id", "Activity ID", "string", ["windows"],
    "The correlation activity id of the event.",
    { aliases: ["ActivityId", "ActivityID"],
      ingest: ["ActivityId", "activity_id", "ActivityID", "winlog.activity_id"] }),
  f("winlog.event_data", "event_data", "Event Data", "object", ["windows"],
    "The event's EventData block, every value as a string. Query one with winlog.event_data.<Name>.",
    { aliases: ["EventData", "winlog_event_data"] }),

  // ── Cloud ─────────────────────────────────────────────────────────────────
  f("cloud.provider", "cloud_provider", "Cloud Provider", "string", ["cloud"],
    "aws, azure, gcp.",
    { aliases: ["cloudProvider", "csp"],
      ingest: ["cloud.provider", "cloud_provider", "cloudProvider"] }),
  f("cloud.region", "region", "Cloud Region", "string", ["cloud"],
    "The region the resource lives in.",
    { aliases: ["awsRegion", "aws_region", "cloud_region", "cloudRegion"],
      ingest: ["awsRegion", "cloud.region", "region", "aws_region", "cloud_region"] }),
  f("cloud.account.id", "account_id", "Cloud Account", "string", ["cloud"],
    "The account, subscription or project that owns the resource.",
    { aliases: ["accountId", "AccountId", "aws_account_id", "awsAccountId", "recipientAccountId", "subscription_id", "subscriptionId", "cloud_account_id"],
      ingest: ["userIdentity.accountId", "cloud.account.id", "account_id", "accountId", "recipientAccountId", "aws_account_id", "subscriptionId", "subscription_id"] }),
  f("cloud.instance.id", "instance_id", "Cloud Instance", "string", ["cloud"],
    "The instance or VM id.",
    { aliases: ["instanceId", "InstanceId", "vm_id", "vmId"],
      ingest: ["instance_id", "instanceId", "InstanceId", "cloud.instance.id", "vm_id"] }),
  f("cloud.service.name", "cloud_service", "Cloud Service", "string", ["cloud"],
    "The service the event came from: s3.amazonaws.com, Microsoft.Compute.",
    // `serviceName` is read (GCP's protoPayload.serviceName arrives flattened
    // under it) behind the dotted-identifier guard, so a Windows service name
    // never lands here; it is not a search alias because it folds onto
    // service.name's `ServiceName`, which is what an analyst typing it means.
    { aliases: ["eventSource", "event_source", "cloudService"],
      ingest: ["eventSource", "cloud.service.name", "cloud_service", "serviceName"] }),
  f("service.name", "service_name", "Service Name", "string", ["windows", "event"],
    "The name of the service the event is about: a Windows service installed (7045) or started, a daemon a record names.",
    { aliases: ["ServiceName", "svc_name"],
      ingest: ["ServiceName", "service_name", "svc_name", "service.name"] }),
  f("cloud.project.id", "project_id", "Cloud Project", "string", ["cloud"],
    "The GCP project or equivalent.",
    { aliases: ["projectId", "gcp_project"],
      ingest: ["project_id", "projectId", "cloud.project.id"] }),

  // ── Container ─────────────────────────────────────────────────────────────
  f("container.id", "container_id", "Container ID", "string", ["container"],
    "The container's id.",
    { aliases: ["containerId", "ContainerId", "docker_id"],
      ingest: ["container_id", "container.id", "containerId"] }),
  f("container.name", "container_name", "Container Name", "string", ["container"],
    "The container's name.",
    { aliases: ["containerName"],
      ingest: ["container_name", "container.name", "containerName"] }),
  f("container.image.name", "image_name", "Container Image", "string", ["container"],
    "The image the container runs.",
    { aliases: ["container_image", "imageName", "containerImage"],
      ingest: ["image_name", "container.image.name", "container_image", "imageName"] }),
  f("container.runtime", "container_runtime", "Container Runtime", "string", ["container"],
    "docker, containerd, cri-o.",
    { aliases: ["runtime"],
      ingest: ["container_runtime", "container.runtime"] }),

  // ── Threat & Detection ────────────────────────────────────────────────────
  f("rule.id", "rule_id", "Rule ID", "string", ["threat"],
    "The id of the signature or rule that fired.",
    { cim: "signature_id", aliases: ["ruleId", "RuleId", "sig_id", "alert_signature_id"],
      // `gid` is not here: auditd's is a group id, Suricata's the generator (XN7-01).
      ingest: ["rule_id", "rule.id", "sig_id", "alert.signature_id", "ruleId"] }),
  f("rule.name", "rule_name", "Rule Name", "string", ["threat"],
    "The name of the signature or rule that fired.",
    { cim: "signature", aliases: ["ruleName", "signature", "signature_name", "sig_name", "sig_msg", "alert_signature"],
      ingest: ["rule_name", "rule.name", "alert.signature", "sig_msg", "ruleName", "signature", "signature_name", "sig_name"] }),
  f("rule.category", "rule_category", "Rule Category", "string", ["threat"],
    "The category the source gives the rule.",
    { aliases: ["alert_category", "signature_category", "ruleCategory"],
      // bare `category` is not here: it is the house category column, and Azure
      // AD's `category: SignInLogs` was becoming the DETECTION's category (XN7-05).
      ingest: ["rule_category", "alert.category", "rule.category"] }),
  f("threat.technique.id", "mitre_technique", "MITRE Technique", "string", ["threat"],
    "The ATT&CK technique id: T1059, T1110.003.",
    { aliases: ["technique_id", "techniqueId", "mitre_technique_id", "mitreTechniqueId", "attack_technique", "mitre_id"],
      ingest: ["mitre_technique_id", "technique_id", "threat.technique.id", "mitreTechniqueId", "attack_technique_id"] }),
  f("threat.tactic.id", "mitre_tactic", "MITRE Tactic", "string", ["threat"],
    "The ATT&CK tactic id: TA0006.",
    { aliases: ["tactic_id", "tacticId", "mitre_tactic_id", "attack_tactic"],
      ingest: ["mitre_tactic_id", "tactic_id", "threat.tactic.id", "attack_tactic_id"] }),
  f("vulnerability.id", "cve", "CVE", "string", ["threat"],
    "The vulnerability identifier: CVE-2024-3094.",
    { cim: "cve", aliases: ["cve_id", "cveId", "CVE", "vuln_id", "vulnerability_id", "vulnerabilityId"],
      ingest: ["cve", "vulnerability_id", "vuln_id", "cve_id", "cveId", "vulnerability.id"] }),
  f("vulnerability.severity", "vuln_severity", "Vulnerability Severity", "string", ["threat"],
    "The severity the scanner assigned: critical, high, medium, low.",
    { aliases: ["vulnerability_severity", "cvss_severity"],
      ingest: ["vulnerability.severity", "vuln_severity", "cvss_severity"] }),
  f("vulnerability.score.base", "cvss_score", "CVSS Score", "float", ["threat"],
    "The CVSS base score.",
    { cim: "cvss", aliases: ["cvss", "cvss_base", "cvss_base_score", "cvssScore", "base_score"],
      ingest: ["vulnerability.score.base", "cvss_score", "cvss", "cvss_base_score", "cvssScore", "base_score"] }),

  // ── Database ──────────────────────────────────────────────────────────────
  f("database.name", "db_name", "Database", "string", ["database"],
    "The database the statement ran against.",
    { aliases: ["dbName", "database_name", "db"],
      ingest: ["database", "db_name", "database.name", "dbName", "database_name", "db"] }),
  f("database.query", "db_query", "Statement", "string", ["database"],
    "The statement that was executed.",
    { cim: "query", aliases: ["sql", "statement", "db_statement", "sql_statement", "query_text", "dbQuery"],
      // `query` deliberately absent — see dns.question.name (XN-002).
      ingest: ["sql", "statement", "database.statement", "db_statement", "sql_statement", "database.query"] }),
  f("database.system", "db_type", "Database Engine", "string", ["database"],
    "postgresql, mysql, mssql, oracle, mongodb.",
    { cim: "vendor_product", aliases: ["db_system", "database_type", "dbType", "db_engine"],
      ingest: ["db_type", "database.type", "db_system", "database_type", "database.system", "db_engine"] }),
];

// ── Lookups ───────────────────────────────────────────────────────────────────

/**
 * Fold a flat spelling for matching: lowercase, and drop every separator.
 * `ip_src`, `IpSrc`, `ip-src` and `ipsrc` all fold to `ipsrc`. This is what
 * lets a model list one spelling and accept every convention of it.
 */
export function foldFieldSpelling(spelling: string): string {
  return spelling.toLowerCase().replace(/[^a-z0-9]/g, "");
}

/** Every spelling of a field: the canonical name, the short name, the aliases. */
export function exnormSpellings(field: ExNormField): string[] {
  return [field.name, field.short, ...field.aliases];
}

/**
 * Flat spellings (no dot) are matched by fold. A DOTTED spelling is matched
 * only against a canonical name, exactly (case-insensitively): dotted names
 * are ECS paths and precise by construction, and folding one would let a
 * catalogued path that is not in the model — `source.address`, `client.ip` —
 * collapse onto an alias of a different field (`SourceAddress`, `clientip`).
 * A dotted name the model does not define is answered "not known" so the
 * engines route it to the normalized document by its family, as before.
 */
const BY_FOLD: ReadonlyMap<string, ExNormField> = (() => {
  const m = new Map<string, ExNormField>();
  for (const field of EXNORM_FIELDS) {
    for (const s of exnormSpellings(field)) {
      if (s.includes(".")) continue;
      const k = foldFieldSpelling(s);
      // First definition wins; the gate refuses a model where two fields fold
      // to the same spelling, so in a shipped build this never triggers.
      if (k && !m.has(k)) m.set(k, field);
    }
  }
  // A FLAT spelling of a canonical dotted name — `host_name`, `winlog_event_id`,
  // `file_hash_sha256`, `user_target_name` — is the name with its dots folded
  // away, so it folds onto the field (XN7-13). Second pass, so a declared alias
  // always wins over a derived one: `user_name` is user.name's own alias first.
  for (const field of EXNORM_FIELDS) {
    const k = foldFieldSpelling(field.name);
    if (k && !m.has(k)) m.set(k, field);
  }
  return m;
})();

const BY_NAME: ReadonlyMap<string, ExNormField> = new Map(EXNORM_FIELDS.map((x) => [x.name.toLowerCase(), x]));

/** The field a spelling means, or undefined when the model does not know it. */
export function resolveExNormField(spelling: string): ExNormField | undefined {
  if (!spelling) return undefined;
  if (spelling.includes(".")) return BY_NAME.get(spelling.toLowerCase());
  return BY_FOLD.get(foldFieldSpelling(spelling));
}

/** True when `spelling` is the field's own canonical name rather than a short name or alias. */
export function isExNormCanonical(field: ExNormField, spelling: string): boolean {
  return field.name.toLowerCase() === spelling.toLowerCase();
}

/** The field by its canonical name. */
export function exnormFieldByName(name: string): ExNormField | undefined {
  return BY_NAME.get(name.toLowerCase());
}

export type ExNormTarget =
  | { kind: "column"; column: ExNormColumn }
  | { kind: "np"; path: string };

/** Where a field's value lives: its typed column, else its path in the normalized document. */
export function exnormTarget(field: ExNormField): ExNormTarget {
  return field.column ? { kind: "column", column: field.column } : { kind: "np", path: field.name };
}

/** The fields of one model, in declaration order. */
export function exnormFieldsOf(modelId: string): ExNormField[] {
  return EXNORM_FIELDS.filter((x) => x.models.includes(modelId));
}

/**
 * The ingest normalizer's pick lists, keyed by canonical name. Only fields
 * that declare `ingest` appear; server/logNormalizer.ts reads its key lists
 * from here so a spelling added to the model is read at ingest too.
 */
/**
 * Spellings that resolve at SEARCH but are never read as raw-record keys.
 * Each is a search alias whose raw-key meaning is ambiguous; the reason is
 * the entry. Everything else a field spells is read at ingest (below).
 */
export const EXNORM_SEARCH_ONLY_INGEST: Readonly<Record<string, string>> = Object.freeze({
  file_hash: "an unnamed algorithm — an md5 under this key would be stored as a sha256",
  dir: "usually a directory, not a network direction; the direction guard would refuse it, so it is not read at all",
  message_id: "Cisco ASA's syslog message id arrives under it (XN7-08); the mail header is read as email.message_id or messageId",
});

/**
 * The ingest normalizer's pick lists, keyed by canonical name. A field's
 * declared `ingest` keys come first, in priority order; then EVERY OTHER
 * SPELLING the field declares — its short name and its aliases — lowest
 * priority, unless listed as search-only above. Search is fold-matched and
 * ingest exact-matched, and the two had drifted: 140 of the model's aliases
 * resolved in a `where` clause and never landed from a record (Sysmon 3's
 * SourceIp/DestinationPort, Windows Computer/AccountName, CIM dest/clientip,
 * PAN srcuser, …), XN7-11, 2026-10-14. Only fields that declare an ingest
 * list appear; the column-only fields are read by the ingest routes' row
 * helper, and passthrough-only fields by their canonical name.
 */
export const EXNORM_INGEST: Readonly<Record<string, readonly string[]>> = Object.freeze(
  Object.fromEntries(EXNORM_FIELDS.filter((x) => x.ingest).map((x) => {
    const seen = new Set<string>(x.ingest!);
    const keys = [...x.ingest!];
    for (const sp of [x.short, ...x.aliases]) {
      if (seen.has(sp) || sp.includes(".") || EXNORM_SEARCH_ONLY_INGEST[sp]) continue;
      seen.add(sp); keys.push(sp);
    }
    return [x.name, keys];
  })),
);

/**
 * Raw keys that MORE THAN ONE field deliberately reads, each with the reason.
 *
 * The rule (the 2.1355.0 external validation's XN-002/003/004): a raw spelling
 * belongs to one canonical field, because a value that lands in two sections is
 * evidence of two event families at once — a SQL statement presented as a DNS
 * question, a referring page presented as the requested one. The exceptions are
 * listed here with why they are safe, and tests/exnorm-model.test.ts holds the
 * model to exactly this list: a key shared and not listed fails, and a key
 * listed but no longer shared fails too, so the list cannot rot.
 */
export const EXNORM_SHARED_INGEST: Readonly<Record<string, { fields: readonly string[]; reason: string }>> = Object.freeze({
  outcome: { fields: ["event.action", "event.outcome"],
    reason: "An explicit outcome is the event's result under its ECS name and, as it always has been, the verdict the action column carries for sources that state nothing else." },
  TargetUserName: { fields: ["user.name", "user.target.name"],
    reason: "On a Windows logon the target account is the account the event is about: it is the target by definition, and the user when no subject account outranks it." },
  EventCode: { fields: ["event.code", "winlog.event_id"],
    reason: "Splunk's EventCode is the Windows event id; the same number is the source's event code and the Windows event identity." },
  event_code: { fields: ["event.code", "winlog.event_id"], reason: "Snake-case spelling of EventCode: the Windows event id is the source's event code." },
  "event.code": { fields: ["event.code", "winlog.event_id"], reason: "ECS spelling of EventCode: the Windows event id is the source's event code." },
  // The bare hash spellings used to be here, shared between process.hash.* and
  // file.hash.*. EXSIEM-106-004 removed that sharing: a bare hash is unscoped
  // evidence and reads into file.hash.* only, so there is nothing left to
  // declare — see the note above process.hash.sha256.
});

/** Every ingest key read by more than one field, with the fields — what EXNORM_SHARED_INGEST must account for. */
export function exnormSharedIngestKeys(): Map<string, string[]> {
  const owners = new Map<string, string[]>();
  // The EFFECTIVE lists (declared keys plus the field's other spellings), so a
  // spelling two fields share through an alias is accounted for too.
  for (const f of EXNORM_FIELDS) for (const k of EXNORM_INGEST[f.name] ?? []) owners.set(k, [...(owners.get(k) ?? []), f.name]);
  return new Map([...owners].filter(([, fs]) => fs.length > 1));
}

/**
 * Fields the normalizer reads ONLY by their canonical ECS name — the ones with
 * no ingest list and no typed column (url.path, file.extension, user.email,
 * event.dataset, …). server/logNormalizer.ts's canonical passthrough reads each
 * of these from a raw record, flat or nested, typed by the model, so every
 * ExNorm field accepts its own canonical name as raw input (XNF-004). The
 * column-only fields (message, source, category, @timestamp, log.level) are
 * read by the ingest routes' row helper under those same names.
 */
export const EXNORM_PASSTHROUGH_FIELDS: readonly ExNormField[] = EXNORM_FIELDS.filter((x) => !x.ingest && !x.column);

export function exnormCounts(): { models: number; fields: number; spellings: number; ingest: number } {
  let spellings = 0, ingest = 0;
  for (const x of EXNORM_FIELDS) {
    spellings += exnormSpellings(x).length;
    ingest += x.ingest?.length ?? 0;
  }
  return { models: EXNORM_MODELS.length, fields: EXNORM_FIELDS.length, spellings, ingest };
}
