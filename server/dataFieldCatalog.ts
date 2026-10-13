/**
 * Built-in data-field catalog — the out-of-box field dictionary for security logs.
 *
 * This used to be an 82-entry array inlined in the /data-fields/seed route while
 * Elastic ECS ships ~850 fields and Splunk CIM several hundred per data model —
 * an analyst coming from either found most of the vocabulary missing. The
 * catalog now lives here as the single source the seed route inserts from, the
 * ExQL engine derives its ECS dotted-path routing from, and
 * tests/data-fields-catalog.test.ts counts.
 *
 * Conventions:
 *  - Field names follow Elastic ECS (dotted paths) wherever ECS defines the
 *    concept; `schemaStandard: "ecs"` entries always carry `ecsFieldPath`.
 *    Splunk CIM equivalents are attached as `cimFieldName` where CIM names one.
 *  - Windows event log (`winlog.*`) and database activity (`database.*`) fields
 *    follow the winlogbeat / OTel conventions and are marked `custom`.
 *  - Dotted ECS fields are queryable in ExQL: normalizeField() routes any path
 *    whose first segment appears in ECS_DOTTED_FIELD_FAMILIES to the
 *    normalized_payload JSONB column (`np.<path>`).
 *
 * Adding a field: append it to its family block. The gate test enforces unique
 * names, valid categories/types, and that ecs-standard entries carry an ECS path.
 */
import { resolveExNormField } from "@shared/exnorm";
import type { DataFieldCategory, DataFieldDataType } from "@shared/schema";

export interface BuiltInDataField {
  fieldName: string;
  displayName: string;
  description: string;
  category: DataFieldCategory;
  dataType: DataFieldDataType;
  format?: string;
  schemaStandard: "ecs" | "cim" | "cef" | "leef" | "custom";
  ecsFieldPath?: string;
  cimFieldName?: string;
  sampleValues?: unknown[];
}

type Extra = Partial<Pick<BuiltInDataField, "format" | "cimFieldName" | "sampleValues">>;

/** ECS-standard field: ecsFieldPath is the field name itself. */
const e = (
  fieldName: string,
  displayName: string,
  category: DataFieldCategory,
  dataType: DataFieldDataType,
  description: string,
  extra: Extra = {},
): BuiltInDataField => ({
  fieldName, displayName, category, dataType, description,
  schemaStandard: "ecs", ecsFieldPath: fieldName, ...extra,
});

/** Non-ECS convention (winlogbeat, OTel, vendor): no ecsFieldPath. */
const x = (
  fieldName: string,
  displayName: string,
  category: DataFieldCategory,
  dataType: DataFieldDataType,
  description: string,
  extra: Extra = {},
): BuiltInDataField => ({
  fieldName, displayName, category, dataType, description,
  schemaStandard: "custom", ...extra,
});

export const BUILT_IN_DATA_FIELDS: BuiltInDataField[] = [
  // ── Base / timestamp ───────────────────────────────────────────────────────
  e("@timestamp", "Event Timestamp", "timestamp", "datetime", "Primary timestamp for the event.", { cimFieldName: "_time" }),
  e("event.created", "Event Created", "timestamp", "datetime", "Timestamp when the event was created by the source."),
  e("event.ingested", "Event Ingested", "timestamp", "datetime", "Timestamp when the event was ingested by the SIEM."),
  e("event.start", "Event Start", "timestamp", "datetime", "Start time of the activity the event describes."),
  e("event.end", "Event End", "timestamp", "datetime", "End time of the activity the event describes."),
  e("event.duration", "Event Duration", "timestamp", "duration", "Duration of the event in nanoseconds (end minus start).", { cimFieldName: "duration" }),

  // ── Event metadata ─────────────────────────────────────────────────────────
  e("event.action", "Event Action", "authentication", "string", "Action captured by the event (login, file-create, process-start).", { cimFieldName: "action", sampleValues: ["login", "logout", "password_change"] }),
  e("event.category", "Event Category", "authentication", "array", "ECS category list of the event (the normalizer stores a list).", { sampleValues: ["authentication", "network", "process", "file"] }),
  e("event.outcome", "Event Outcome", "authentication", "string", "Outcome of the event.", { sampleValues: ["success", "failure", "unknown"] }),
  e("event.type", "Event Type", "authentication", "array", "ECS sub-categorization list of the event (the normalizer stores a list).", { sampleValues: ["start", "end", "creation", "denied"] }),
  e("event.agent_id_status", "Agent ID Status", "system", "string", "Validation status of the agent identity on the event.", { sampleValues: ["verified", "mismatch", "missing"] }),
  e("event.code", "Event Code", "system", "string", "Identification code for the event (e.g. Windows event ID, Sysmon ID).", { cimFieldName: "signature_id" }),
  e("event.dataset", "Event Dataset", "system", "string", "Name of the dataset the event belongs to.", { sampleValues: ["windows.security", "aws.cloudtrail"] }),
  e("event.hash", "Event Hash", "system", "string", "Hash of the raw event, for integrity verification."),
  e("event.id", "Event ID", "system", "string", "Unique identifier for the event.", { cimFieldName: "event_id" }),
  e("event.kind", "Event Kind", "system", "string", "High-level ECS kind of the event.", { sampleValues: ["event", "alert", "metric", "state"] }),
  e("event.module", "Event Module", "system", "string", "Name of the module or integration that produced the event."),
  e("event.original", "Original Event", "system", "string", "Raw text of the event before any parsing.", { cimFieldName: "_raw" }),
  e("event.provider", "Event Provider", "system", "string", "Source/provider of the event (Windows channel provider, cloud service)."),
  e("event.reason", "Event Reason", "system", "string", "Reason why the event happened, per the source (e.g. deny reason)."),
  e("event.reference", "Event Reference", "system", "string", "URL linking to additional source information about the event."),
  e("event.risk_score", "Event Risk Score", "system", "float", "Risk score assigned to the event by the source."),
  e("event.risk_score_norm", "Normalized Risk Score", "system", "float", "Risk score normalized to a 0-100 scale."),
  e("event.sequence", "Event Sequence", "system", "integer", "Monotonically increasing sequence number from the source."),
  e("event.severity", "Event Severity", "system", "integer", "Numeric severity of the event as reported by the source.", { cimFieldName: "severity_id" }),
  e("event.timezone", "Event Timezone", "system", "string", "Timezone of the source when it differs from the timestamp offset."),
  e("event.url", "Event URL", "system", "string", "URL linking to the event in the source console.", { format: "url" }),

  // ── Message / labels / tracing / ECS meta ──────────────────────────────────
  e("message", "Log Message", "system", "string", "Human-readable log message body.", { cimFieldName: "raw" }),
  e("tags", "Tags", "system", "array", "List of keywords attached to the event."),
  e("labels", "Labels", "system", "object", "Custom key/value labels attached to the event."),
  e("ecs.version", "ECS Version", "system", "string", "Version of the Elastic Common Schema the event conforms to."),
  e("trace.id", "Trace ID", "system", "string", "Distributed-tracing trace identifier the event belongs to."),
  e("transaction.id", "Transaction ID", "system", "string", "Distributed-tracing transaction identifier."),
  e("span.id", "Span ID", "system", "string", "Distributed-tracing span identifier."),

  // ── Agent (collection) ─────────────────────────────────────────────────────
  e("agent.build.original", "Agent Build", "system", "string", "Extended build information of the collection agent."),
  e("agent.ephemeral_id", "Agent Ephemeral ID", "system", "string", "Ephemeral identifier of the agent instance (changes on restart)."),
  e("agent.id", "Agent ID", "system", "string", "Unique identifier of the collection agent."),
  e("agent.name", "Agent Name", "system", "string", "Custom name of the collection agent."),
  e("agent.type", "Agent Type", "system", "string", "Type of collection agent.", { sampleValues: ["filebeat", "winlogbeat", "syslog"] }),
  e("agent.version", "Agent Version", "system", "string", "Version of the collection agent."),

  // ── Log origin / syslog ────────────────────────────────────────────────────
  e("log.file.path", "Log File Path", "system", "string", "Path of the log file the event was read from.", { cimFieldName: "source" }),
  e("log.level", "Log Level", "system", "string", "Severity level of the log line.", { cimFieldName: "severity", sampleValues: ["debug", "info", "warn", "error", "critical"] }),
  e("log.logger", "Logger Name", "system", "string", "Name of the logger that produced the line."),
  e("log.origin.file.line", "Origin File Line", "system", "integer", "Source-code line that produced the log line."),
  e("log.origin.file.name", "Origin File Name", "system", "string", "Source-code file that produced the log line."),
  e("log.origin.function", "Origin Function", "system", "string", "Source-code function that produced the log line."),
  e("log.syslog.appname", "Syslog App Name", "system", "string", "Syslog APP-NAME field."),
  e("log.syslog.facility.code", "Syslog Facility Code", "system", "integer", "Syslog facility number."),
  e("log.syslog.facility.name", "Syslog Facility Name", "system", "string", "Syslog facility keyword.", { sampleValues: ["auth", "daemon", "local0"] }),
  e("log.syslog.hostname", "Syslog Hostname", "system", "string", "Syslog HOSTNAME field."),
  e("log.syslog.msgid", "Syslog Message ID", "system", "string", "Syslog MSGID field."),
  e("log.syslog.priority", "Syslog Priority", "system", "integer", "Syslog PRI value."),
  e("log.syslog.procid", "Syslog Process ID", "system", "string", "Syslog PROCID field."),
  e("log.syslog.severity.code", "Syslog Severity Code", "system", "integer", "Syslog severity number."),
  e("log.syslog.severity.name", "Syslog Severity Name", "system", "string", "Syslog severity keyword.", { sampleValues: ["err", "warning", "notice", "info"] }),

  // ── Source ─────────────────────────────────────────────────────────────────
  e("source.address", "Source Address", "network", "string", "Raw source address as it appears in the event (IP or hostname).", { cimFieldName: "src" }),
  e("source.bytes", "Source Bytes", "network", "integer", "Bytes sent from the source to the destination.", { cimFieldName: "bytes_out" }),
  e("source.domain", "Source Domain", "network", "string", "Domain name of the source."),
  e("source.ip", "Source IP", "network", "ip", "IP address of the connection source.", { format: "ip", cimFieldName: "src_ip", sampleValues: ["192.168.1.1", "10.0.0.1", "172.16.0.1"] }),
  e("source.mac", "Source MAC", "network", "string", "MAC address of the source.", { format: "mac", cimFieldName: "src_mac" }),
  e("source.nat.ip", "Source NAT IP", "network", "ip", "Post-NAT translated source IP.", { format: "ip", cimFieldName: "src_translated_ip" }),
  e("source.nat.port", "Source NAT Port", "network", "integer", "Post-NAT translated source port.", { cimFieldName: "src_translated_port" }),
  e("source.packets", "Source Packets", "network", "integer", "Packets sent from the source to the destination."),
  e("source.port", "Source Port", "network", "integer", "Port of the connection source.", { cimFieldName: "src_port", sampleValues: [49152, 51234] }),
  e("source.registered_domain", "Source Registered Domain", "network", "string", "Highest registered domain of the source, stripped of subdomains."),
  e("source.subdomain", "Source Subdomain", "network", "string", "Subdomain portion of the source domain."),
  e("source.top_level_domain", "Source TLD", "network", "string", "Effective top-level domain of the source.", { sampleValues: ["com", "co.uk"] }),
  e("source.as.number", "Source AS Number", "network", "integer", "Autonomous system number of the source."),
  e("source.as.organization.name", "Source AS Organization", "network", "string", "Organization operating the source autonomous system."),
  e("source.user.name", "Source User", "authentication", "string", "Username on the source side of the event (the actor).", { cimFieldName: "src_user" }),
  e("source.user.id", "Source User ID", "user", "string", "Unique identifier of the user on the source side."),
  e("source.user.domain", "Source User Domain", "user", "string", "Directory domain of the user on the source side."),
  e("source.user.email", "Source User Email", "user", "string", "Email address of the user on the source side.", { format: "email" }),

  // ── Source geo ─────────────────────────────────────────────────────────────
  e("source.geo.city_name", "Source City", "geo", "string", "City of the source IP's geolocation.", { cimFieldName: "src_city" }),
  e("source.geo.continent_code", "Source Continent Code", "geo", "string", "Two-letter continent code of the source.", { sampleValues: ["NA", "EU", "AS"] }),
  e("source.geo.continent_name", "Source Continent", "geo", "string", "Continent of the source IP's geolocation."),
  e("source.geo.country_iso_code", "Source Country Code", "geo", "string", "ISO country code of the source.", { sampleValues: ["US", "DE", "CN"] }),
  e("source.geo.country_name", "Source Country", "geo", "string", "Country of the source IP's geolocation.", { cimFieldName: "src_country" }),
  e("source.geo.location", "Source Location", "geo", "object", "Latitude/longitude of the source IP's geolocation."),
  e("source.geo.name", "Source Locality Name", "geo", "string", "User-defined description of the source location (e.g. site name)."),
  e("source.geo.postal_code", "Source Postal Code", "geo", "string", "Postal code of the source IP's geolocation."),
  e("source.geo.region_iso_code", "Source Region Code", "geo", "string", "ISO region code of the source.", { sampleValues: ["US-CA", "DE-BE"] }),
  e("source.geo.region_name", "Source Region", "geo", "string", "Region (state/province) of the source IP's geolocation."),
  e("source.geo.timezone", "Source Timezone", "geo", "string", "Timezone of the source IP's geolocation."),

  // ── Destination ────────────────────────────────────────────────────────────
  e("destination.address", "Destination Address", "network", "string", "Raw destination address as it appears in the event.", { cimFieldName: "dest" }),
  e("destination.bytes", "Destination Bytes", "network", "integer", "Bytes sent from the destination to the source.", { cimFieldName: "bytes_in" }),
  e("destination.domain", "Destination Domain", "network", "string", "Domain name of the destination.", { cimFieldName: "dest_host" }),
  e("destination.ip", "Destination IP", "network", "ip", "IP address of the connection destination.", { format: "ip", cimFieldName: "dest_ip", sampleValues: ["8.8.8.8", "1.1.1.1"] }),
  e("destination.mac", "Destination MAC", "network", "string", "MAC address of the destination.", { format: "mac", cimFieldName: "dest_mac" }),
  e("destination.nat.ip", "Destination NAT IP", "network", "ip", "Pre-NAT destination IP as seen by the client.", { format: "ip", cimFieldName: "dest_translated_ip" }),
  e("destination.nat.port", "Destination NAT Port", "network", "integer", "Pre-NAT destination port as seen by the client.", { cimFieldName: "dest_translated_port" }),
  e("destination.packets", "Destination Packets", "network", "integer", "Packets sent from the destination to the source."),
  e("destination.port", "Destination Port", "network", "integer", "Port of the connection destination.", { cimFieldName: "dest_port", sampleValues: [443, 80, 22] }),
  e("destination.registered_domain", "Destination Registered Domain", "network", "string", "Highest registered domain of the destination."),
  e("destination.subdomain", "Destination Subdomain", "network", "string", "Subdomain portion of the destination domain."),
  e("destination.top_level_domain", "Destination TLD", "network", "string", "Effective top-level domain of the destination."),
  e("destination.as.number", "Destination AS Number", "network", "integer", "Autonomous system number of the destination."),
  e("destination.as.organization.name", "Destination AS Organization", "network", "string", "Organization operating the destination autonomous system."),
  e("destination.user.name", "Destination User", "user", "string", "Username on the destination side of the event (the target account).", { cimFieldName: "dest_user" }),
  e("destination.user.id", "Destination User ID", "user", "string", "Unique identifier of the user on the destination side."),
  e("destination.user.domain", "Destination User Domain", "user", "string", "Directory domain of the user on the destination side."),

  // ── Destination geo ────────────────────────────────────────────────────────
  e("destination.geo.city_name", "Destination City", "geo", "string", "City of the destination IP's geolocation.", { cimFieldName: "dest_city" }),
  e("destination.geo.continent_code", "Destination Continent Code", "geo", "string", "Two-letter continent code of the destination."),
  e("destination.geo.continent_name", "Destination Continent", "geo", "string", "Continent of the destination IP's geolocation."),
  e("destination.geo.country_iso_code", "Destination Country Code", "geo", "string", "ISO country code of the destination."),
  e("destination.geo.country_name", "Destination Country", "geo", "string", "Country of the destination IP's geolocation.", { cimFieldName: "dest_country" }),
  e("destination.geo.location", "Destination Location", "geo", "object", "Latitude/longitude of the destination IP's geolocation."),
  e("destination.geo.name", "Destination Locality Name", "geo", "string", "User-defined description of the destination location."),
  e("destination.geo.postal_code", "Destination Postal Code", "geo", "string", "Postal code of the destination IP's geolocation."),
  e("destination.geo.region_iso_code", "Destination Region Code", "geo", "string", "ISO region code of the destination."),
  e("destination.geo.region_name", "Destination Region", "geo", "string", "Region (state/province) of the destination IP's geolocation."),
  e("destination.geo.timezone", "Destination Timezone", "geo", "string", "Timezone of the destination IP's geolocation."),

  // ── Client / Server (proxied and load-balanced traffic) ────────────────────
  e("client.address", "Client Address", "network", "string", "Raw client address (IP or hostname) as it appears in the event."),
  e("client.bytes", "Client Bytes", "network", "integer", "Bytes sent from the client to the server."),
  e("client.domain", "Client Domain", "network", "string", "Domain name of the client."),
  e("client.ip", "Client IP", "network", "ip", "IP address of the client (originating side of the session).", { format: "ip" }),
  e("client.mac", "Client MAC", "network", "string", "MAC address of the client.", { format: "mac" }),
  e("client.nat.ip", "Client NAT IP", "network", "ip", "Post-NAT translated client IP.", { format: "ip" }),
  e("client.packets", "Client Packets", "network", "integer", "Packets sent from the client to the server."),
  e("client.port", "Client Port", "network", "integer", "Port of the client side of the session."),
  e("client.user.name", "Client User", "user", "string", "Username on the client side of the session."),
  e("server.address", "Server Address", "network", "string", "Raw server address (IP or hostname) as it appears in the event."),
  e("server.bytes", "Server Bytes", "network", "integer", "Bytes sent from the server to the client."),
  e("server.domain", "Server Domain", "network", "string", "Domain name of the server."),
  e("server.ip", "Server IP", "network", "ip", "IP address of the server (responding side of the session).", { format: "ip" }),
  e("server.mac", "Server MAC", "network", "string", "MAC address of the server.", { format: "mac" }),
  e("server.nat.ip", "Server NAT IP", "network", "ip", "Pre-NAT server IP as seen by the client.", { format: "ip" }),
  e("server.packets", "Server Packets", "network", "integer", "Packets sent from the server to the client."),
  e("server.port", "Server Port", "network", "integer", "Port of the server side of the session."),
  e("server.user.name", "Server User", "user", "string", "Username on the server side of the session."),

  // ── Network ────────────────────────────────────────────────────────────────
  e("network.application", "Network Application", "network", "string", "Application-layer protocol or app detected on the flow.", { cimFieldName: "app", sampleValues: ["ssl", "dns", "office365"] }),
  e("network.bytes", "Network Bytes", "network", "integer", "Total bytes transferred in both directions.", { cimFieldName: "bytes" }),
  e("network.community_id", "Community ID", "network", "string", "Community ID flow hash for cross-tool flow correlation."),
  e("network.direction", "Network Direction", "network", "string", "Direction of the network traffic relative to the perimeter or host.", { sampleValues: ["inbound", "outbound", "internal", "external"] }),
  e("network.forwarded_ip", "Forwarded IP", "network", "ip", "Host IP from a forwarded-for style header.", { format: "ip" }),
  e("network.iana_number", "IANA Protocol Number", "network", "string", "IANA protocol number of the transport.", { sampleValues: ["6", "17", "1"] }),
  e("network.name", "Network Name", "network", "string", "Name of the network the event traversed.", { sampleValues: ["guest_wifi", "corp_vlan_12"] }),
  e("network.packets", "Network Packets", "network", "integer", "Total packets transferred in both directions.", { cimFieldName: "packets" }),
  e("network.protocol", "Network Protocol", "network", "string", "Application protocol detected on the flow.", { cimFieldName: "app", sampleValues: ["http", "dns", "ssh"] }),
  e("network.transport", "Network Transport", "network", "string", "Transport-layer protocol of the flow.", { cimFieldName: "transport", sampleValues: ["tcp", "udp", "icmp"] }),
  e("network.type", "Network Type", "network", "string", "Layer-3 type of the flow.", { sampleValues: ["ipv4", "ipv6"] }),
  e("network.vlan.id", "VLAN ID", "network", "string", "VLAN identifier the traffic was observed on.", { cimFieldName: "vlan" }),
  // Not an ECS field (ECS puts interfaces under observer.*); it is where the
  // normalizer stores a firewall's `interface=`/`iface=` and where ExNorm reads it.
  x("network.interface.name", "Network Interface", "network", "string", "Interface the traffic was observed on, as the device named it.", { sampleValues: ["eth0", "port1", "ge-0/0/0"] }),
  e("network.vlan.name", "VLAN Name", "network", "string", "Name of the VLAN the traffic was observed on."),

  // ── Observer (firewalls, sensors, network devices) ─────────────────────────
  e("observer.egress.interface.name", "Egress Interface", "observer", "string", "Interface the traffic left the observer on.", { cimFieldName: "dest_interface" }),
  e("observer.egress.zone", "Egress Zone", "observer", "string", "Network zone of the outbound interface.", { cimFieldName: "dest_zone" }),
  e("observer.hostname", "Observer Hostname", "observer", "string", "Hostname of the device that observed the event.", { cimFieldName: "dvc" }),
  e("observer.ingress.interface.name", "Ingress Interface", "observer", "string", "Interface the traffic reached the observer on.", { cimFieldName: "src_interface" }),
  e("observer.ingress.zone", "Ingress Zone", "observer", "string", "Network zone of the inbound interface.", { cimFieldName: "src_zone" }),
  e("observer.ip", "Observer IP", "observer", "ip", "IP address of the observing device.", { format: "ip", cimFieldName: "dvc_ip" }),
  e("observer.mac", "Observer MAC", "observer", "string", "MAC address of the observing device.", { format: "mac" }),
  e("observer.name", "Observer Name", "observer", "string", "Custom name of the observing device."),
  e("observer.product", "Observer Product", "observer", "string", "Product name of the observing device.", { sampleValues: ["PAN-OS", "FortiGate", "Suricata"] }),
  e("observer.serial_number", "Observer Serial Number", "observer", "string", "Serial number of the observing device."),
  e("observer.type", "Observer Type", "observer", "string", "Type of the observing device.", { sampleValues: ["firewall", "ids", "proxy", "sensor"] }),
  e("observer.vendor", "Observer Vendor", "observer", "string", "Vendor of the observing device.", { cimFieldName: "vendor" }),
  e("observer.version", "Observer Version", "observer", "string", "Software/firmware version of the observing device."),

  // ── Host ───────────────────────────────────────────────────────────────────
  e("host.architecture", "Host Architecture", "host", "string", "CPU architecture of the host.", { sampleValues: ["x86_64", "arm64"] }),
  e("host.boot.id", "Host Boot ID", "host", "string", "Unique identifier of the host's current boot."),
  e("host.cpu.usage", "Host CPU Usage", "host", "float", "CPU utilization of the host as a 0-1 fraction."),
  e("host.disk.read.bytes", "Host Disk Read Bytes", "host", "integer", "Bytes read from disk on the host in the reporting window."),
  e("host.disk.write.bytes", "Host Disk Write Bytes", "host", "integer", "Bytes written to disk on the host in the reporting window."),
  e("host.domain", "Host Domain", "host", "string", "Directory domain the host is joined to."),
  e("host.hostname", "Hostname", "host", "string", "Hostname reported by the host itself.", { cimFieldName: "dvc_name" }),
  e("host.id", "Host ID", "host", "string", "Unique host identifier (machine ID, cloud instance ID)."),
  e("host.ip", "Host IP", "host", "array", "IP addresses of the host (a list).", { format: "ip", cimFieldName: "dvc_ip" }),
  e("host.mac", "Host MAC", "host", "string", "MAC addresses of the host.", { format: "mac" }),
  e("host.name", "Host Name", "host", "string", "Canonical name of the host in the SIEM.", { cimFieldName: "host" }),
  e("host.network.egress.bytes", "Host Egress Bytes", "host", "integer", "Bytes sent by the host in the reporting window."),
  e("host.network.egress.packets", "Host Egress Packets", "host", "integer", "Packets sent by the host in the reporting window."),
  e("host.network.ingress.bytes", "Host Ingress Bytes", "host", "integer", "Bytes received by the host in the reporting window."),
  e("host.network.ingress.packets", "Host Ingress Packets", "host", "integer", "Packets received by the host in the reporting window."),
  e("host.os.family", "OS Family", "host", "string", "Operating system family.", { sampleValues: ["windows", "debian", "redhat"] }),
  e("host.os.full", "OS Full Name", "host", "string", "Full operating system name with version."),
  e("host.os.kernel", "OS Kernel", "host", "string", "Kernel version of the host."),
  e("host.os.name", "OS Name", "host", "string", "Operating system name.", { cimFieldName: "os", sampleValues: ["Windows", "Linux", "macOS"] }),
  e("host.os.platform", "OS Platform", "host", "string", "Operating system platform.", { sampleValues: ["windows", "ubuntu", "darwin"] }),
  e("host.os.type", "OS Type", "host", "string", "Broad OS classification.", { sampleValues: ["windows", "linux", "macos", "ios"] }),
  e("host.os.version", "OS Version", "host", "string", "Operating system version."),
  e("host.risk.calculated_level", "Host Risk Level", "host", "string", "Qualitative risk level calculated for the host.", { sampleValues: ["Low", "Moderate", "High", "Critical"] }),
  e("host.risk.calculated_score", "Host Risk Score", "host", "float", "Numeric risk score calculated for the host."),
  e("host.type", "Host Type", "host", "string", "Type of host.", { sampleValues: ["server", "workstation", "container", "vm"] }),
  e("host.uptime", "Host Uptime", "host", "duration", "Seconds the host has been up."),

  // ── User ───────────────────────────────────────────────────────────────────
  e("user.name", "Username", "user", "string", "Short name or login of the user.", { cimFieldName: "user" }),
  e("user.id", "User ID", "user", "string", "Unique identifier of the user (SID, UID, GUID).", { cimFieldName: "user_id" }),
  e("user.email", "User Email", "user", "string", "Email address of the user.", { format: "email" }),
  e("user.domain", "User Domain", "user", "string", "Directory domain of the user account."),
  e("user.full_name", "User Full Name", "user", "string", "Full display name of the user."),
  e("user.hash", "User Hash", "user", "string", "Anonymized/hashed identifier of the user."),
  e("user.roles", "User Roles", "user", "array", "Roles or groups assigned to the user at event time.", { cimFieldName: "user_role" }),
  e("user.group.domain", "User Group Domain", "user", "string", "Directory domain of the user's group."),
  e("user.group.id", "User Group ID", "user", "string", "Unique identifier of the user's group."),
  e("user.group.name", "User Group", "user", "string", "Name of the group the user belongs to.", { cimFieldName: "user_group" }),
  e("user.changes.name", "Changed User", "user", "string", "Username of the account that was changed by this event."),
  e("user.changes.id", "Changed User ID", "user", "string", "Identifier of the account that was changed by this event."),
  e("user.effective.name", "Effective User", "user", "string", "Username after privilege escalation (e.g. sudo target)."),
  e("user.effective.id", "Effective User ID", "user", "string", "Identifier of the effective user after escalation."),
  e("user.effective.domain", "Effective User Domain", "user", "string", "Directory domain of the effective user."),
  e("user.target.name", "Target User", "user", "string", "Username of the account the action was taken on.", { cimFieldName: "dest_user" }),
  e("user.target.id", "Target User ID", "user", "string", "Identifier of the account the action was taken on."),
  e("user.target.domain", "Target User Domain", "user", "string", "Directory domain of the target user."),
  e("user.target.group.name", "Target User Group", "user", "string", "Group of the account the action was taken on."),
  e("user.risk.calculated_level", "User Risk Level", "user", "string", "Qualitative risk level calculated for the user.", { sampleValues: ["Low", "Moderate", "High", "Critical"] }),
  e("user.risk.calculated_score", "User Risk Score", "user", "float", "Numeric risk score calculated for the user."),
  e("group.domain", "Group Domain", "user", "string", "Directory domain of the group in the event."),
  e("group.id", "Group ID", "user", "string", "Unique identifier of the group in the event."),
  e("group.name", "Group Name", "user", "string", "Name of the group in the event."),
  e("organization.id", "Organization ID", "system", "string", "Unique identifier of the organization the event belongs to."),
  e("organization.name", "Organization Name", "system", "string", "Name of the organization the event belongs to."),

  // ── Process ────────────────────────────────────────────────────────────────
  e("process.args", "Process Arguments", "process", "array", "Array of process arguments.", { cimFieldName: "process" }),
  e("process.args_count", "Process Argument Count", "process", "integer", "Number of process arguments."),
  e("process.command_line", "Command Line", "process", "string", "Full command line that started the process.", { cimFieldName: "process" }),
  e("process.end", "Process End", "process", "datetime", "Time the process ended."),
  e("process.entity_id", "Process Entity ID", "process", "string", "Globally unique process identifier (survives PID reuse).", { cimFieldName: "process_guid" }),
  e("process.env_vars", "Process Environment", "process", "array", "Environment variables set when the process started."),
  e("process.executable", "Process Executable", "process", "string", "Absolute path to the process executable.", { cimFieldName: "process_path" }),
  e("process.exit_code", "Process Exit Code", "process", "integer", "Exit code of the process."),
  e("process.interactive", "Process Interactive", "process", "boolean", "Whether the process is associated with an interactive session."),
  e("process.name", "Process Name", "process", "string", "Process name (basename of the executable).", { cimFieldName: "process_name" }),
  e("process.pgid", "Process Group ID", "process", "integer", "Process group leader ID."),
  e("process.pid", "Process ID", "process", "integer", "Process ID.", { cimFieldName: "process_id" }),
  e("process.start", "Process Start", "process", "datetime", "Time the process started."),
  e("process.thread.id", "Thread ID", "process", "integer", "Thread ID within the process."),
  e("process.thread.name", "Thread Name", "process", "string", "Thread name within the process."),
  e("process.title", "Process Title", "process", "string", "Process title as shown by ps (may be rewritten by the process)."),
  e("process.uptime", "Process Uptime", "process", "duration", "Seconds the process has been running."),
  e("process.working_directory", "Working Directory", "process", "string", "Working directory of the process.", { cimFieldName: "process_current_directory" }),
  e("process.user.name", "Process User", "process", "string", "User the process runs as."),
  e("process.user.id", "Process User ID", "process", "string", "Identifier of the user the process runs as."),
  e("process.real_user.name", "Process Real User", "process", "string", "Real (pre-setuid) user of the process."),
  e("process.real_user.id", "Process Real User ID", "process", "string", "Identifier of the real user of the process."),
  e("process.saved_user.name", "Process Saved User", "process", "string", "Saved user of the process (POSIX saved set-user-ID)."),
  e("process.hash.md5", "Process MD5", "process", "string", "MD5 hash of the process executable.", { cimFieldName: "process_hash" }),
  e("process.hash.sha1", "Process SHA1", "process", "string", "SHA-1 hash of the process executable."),
  e("process.hash.sha256", "Process SHA256", "process", "string", "SHA-256 hash of the process executable."),
  e("process.hash.sha512", "Process SHA512", "process", "string", "SHA-512 hash of the process executable."),
  e("process.hash.ssdeep", "Process ssdeep", "process", "string", "ssdeep fuzzy hash of the process executable."),
  e("process.code_signature.exists", "Process Signature Exists", "process", "boolean", "Whether the process binary carries a code signature."),
  e("process.code_signature.status", "Process Signature Status", "process", "string", "Additional signature status when validation failed.", { sampleValues: ["ERROR_UNTRUSTED_ROOT"] }),
  e("process.code_signature.subject_name", "Process Signature Subject", "process", "string", "Subject name of the process code-signing certificate."),
  e("process.code_signature.trusted", "Process Signature Trusted", "process", "boolean", "Whether the process signature chains to a trusted root."),
  e("process.code_signature.valid", "Process Signature Valid", "process", "boolean", "Whether the process signature verifies against the binary."),
  e("process.pe.company", "Process PE Company", "process", "string", "Company name from the executable's PE header."),
  e("process.pe.description", "Process PE Description", "process", "string", "File description from the executable's PE header."),
  e("process.pe.file_version", "Process PE File Version", "process", "string", "File version from the executable's PE header."),
  e("process.pe.imphash", "Process Imphash", "process", "string", "Import-table hash of the process executable."),
  e("process.pe.original_file_name", "Process PE Original Name", "process", "string", "Original file name from the executable's PE header."),
  e("process.pe.product", "Process PE Product", "process", "string", "Product name from the executable's PE header."),
  e("process.parent.args", "Parent Process Arguments", "process", "array", "Array of parent process arguments."),
  e("process.parent.command_line", "Parent Command Line", "process", "string", "Full command line that started the parent process.", { cimFieldName: "parent_process" }),
  e("process.parent.entity_id", "Parent Process Entity ID", "process", "string", "Globally unique identifier of the parent process.", { cimFieldName: "parent_process_guid" }),
  e("process.parent.executable", "Parent Process Executable", "process", "string", "Absolute path of the parent process executable.", { cimFieldName: "parent_process_path" }),
  e("process.parent.name", "Parent Process Name", "process", "string", "Name of the parent process.", { cimFieldName: "parent_process_name" }),
  e("process.parent.pid", "Parent Process ID", "process", "integer", "Process ID of the parent.", { cimFieldName: "parent_process_id" }),
  e("process.parent.start", "Parent Process Start", "process", "datetime", "Time the parent process started."),
  e("process.parent.user.name", "Parent Process User", "process", "string", "User the parent process runs as."),
  e("process.session_leader.entity_id", "Session Leader Entity ID", "process", "string", "Entity ID of the session leader process."),
  e("process.session_leader.name", "Session Leader Name", "process", "string", "Name of the session leader process (often the login shell)."),
  e("process.session_leader.pid", "Session Leader PID", "process", "integer", "Process ID of the session leader."),

  // ── DLL / loaded modules ───────────────────────────────────────────────────
  e("dll.name", "DLL Name", "process", "string", "Name of the loaded library.", { sampleValues: ["kernel32.dll"] }),
  e("dll.path", "DLL Path", "process", "string", "Full path of the loaded library.", { cimFieldName: "loaded_file_path" }),
  e("dll.hash.md5", "DLL MD5", "process", "string", "MD5 hash of the loaded library."),
  e("dll.hash.sha1", "DLL SHA1", "process", "string", "SHA-1 hash of the loaded library."),
  e("dll.hash.sha256", "DLL SHA256", "process", "string", "SHA-256 hash of the loaded library."),
  e("dll.code_signature.subject_name", "DLL Signature Subject", "process", "string", "Subject name of the library's code-signing certificate."),
  e("dll.code_signature.trusted", "DLL Signature Trusted", "process", "boolean", "Whether the library's signature chains to a trusted root."),
  e("dll.pe.original_file_name", "DLL PE Original Name", "process", "string", "Original file name from the library's PE header."),

  // ── File ───────────────────────────────────────────────────────────────────
  e("file.accessed", "File Accessed", "file", "datetime", "Last access time of the file."),
  e("file.attributes", "File Attributes", "file", "array", "Attributes of the file.", { sampleValues: ["readonly", "hidden", "system"] }),
  e("file.created", "File Created", "file", "datetime", "Creation time of the file.", { cimFieldName: "file_create_time" }),
  e("file.ctime", "File Changed", "file", "datetime", "Last metadata-change time of the file."),
  e("file.device", "File Device", "file", "string", "Device the file resides on."),
  e("file.directory", "File Directory", "file", "string", "Directory containing the file."),
  e("file.drive_letter", "File Drive Letter", "file", "string", "Windows drive letter the file resides on."),
  e("file.extension", "File Extension", "file", "string", "File extension without the dot.", { sampleValues: ["exe", "dll", "ps1", "sh"] }),
  e("file.gid", "File Group ID", "file", "string", "Primary group ID of the file."),
  e("file.group", "File Group", "file", "string", "Primary group name of the file."),
  e("file.hash.md5", "File MD5", "file", "string", "MD5 hash of the file.", { cimFieldName: "file_hash" }),
  e("file.hash.sha1", "File SHA1", "file", "string", "SHA-1 hash of the file."),
  e("file.hash.sha256", "File SHA256", "file", "string", "SHA-256 hash of the file."),
  e("file.hash.sha512", "File SHA512", "file", "string", "SHA-512 hash of the file."),
  e("file.hash.ssdeep", "File ssdeep", "file", "string", "ssdeep fuzzy hash of the file."),
  e("file.inode", "File Inode", "file", "string", "Inode of the file."),
  e("file.mime_type", "File MIME Type", "file", "string", "MIME type of the file content.", { sampleValues: ["application/x-dosexec", "text/plain"] }),
  e("file.mode", "File Mode", "file", "string", "POSIX mode of the file in octal.", { sampleValues: ["0644", "0755"] }),
  e("file.mtime", "File Modified", "file", "datetime", "Last content-modification time of the file.", { cimFieldName: "file_modify_time" }),
  e("file.name", "File Name", "file", "string", "Name of the file including extension.", { cimFieldName: "file_name" }),
  e("file.owner", "File Owner", "file", "string", "Owner of the file."),
  e("file.path", "File Path", "file", "string", "Full path to the file.", { cimFieldName: "file_path" }),
  e("file.size", "File Size", "file", "integer", "Size of the file in bytes.", { cimFieldName: "file_size" }),
  e("file.target_path", "File Target Path", "file", "string", "Target path of a symbolic link or file operation."),
  e("file.type", "File Type", "file", "string", "Type of the file object.", { sampleValues: ["file", "directory", "symlink"] }),
  e("file.uid", "File UID", "file", "string", "User ID of the file owner."),
  e("file.code_signature.exists", "File Signature Exists", "file", "boolean", "Whether the file carries a code signature."),
  e("file.code_signature.status", "File Signature Status", "file", "string", "Additional signature status when validation failed."),
  e("file.code_signature.subject_name", "File Signature Subject", "file", "string", "Subject name of the file's code-signing certificate."),
  e("file.code_signature.trusted", "File Signature Trusted", "file", "boolean", "Whether the file's signature chains to a trusted root."),
  e("file.pe.company", "File PE Company", "file", "string", "Company name from the file's PE header."),
  e("file.pe.imphash", "File Imphash", "file", "string", "Import-table hash of the PE file."),
  e("file.pe.original_file_name", "File PE Original Name", "file", "string", "Original file name from the file's PE header."),

  // ── Windows registry ───────────────────────────────────────────────────────
  e("registry.data.bytes", "Registry Data Bytes", "registry", "string", "Original binary registry value data, base64-encoded."),
  e("registry.data.strings", "Registry Data Strings", "registry", "array", "Registry value content as read-friendly strings."),
  e("registry.data.type", "Registry Data Type", "registry", "string", "Type of the registry value.", { sampleValues: ["REG_SZ", "REG_DWORD", "REG_BINARY"] }),
  e("registry.hive", "Registry Hive", "registry", "string", "Abbreviated registry hive.", { sampleValues: ["HKLM", "HKCU", "HKU"] }),
  e("registry.key", "Registry Key", "registry", "string", "Registry key path without the hive.", { cimFieldName: "registry_key_name" }),
  e("registry.path", "Registry Path", "registry", "string", "Full registry path including hive, key and value.", { cimFieldName: "registry_path" }),
  e("registry.value", "Registry Value Name", "registry", "string", "Name of the registry value written or read.", { cimFieldName: "registry_value_name" }),

  // ── DNS ────────────────────────────────────────────────────────────────────
  e("dns.answers.class", "DNS Answer Class", "dns", "string", "Class of a DNS answer record.", { sampleValues: ["IN"] }),
  e("dns.answers.data", "DNS Answer Data", "dns", "array", "Data of the DNS answer records.", { cimFieldName: "answer" }),
  e("dns.answers.name", "DNS Answer Name", "dns", "string", "Domain name the answer record refers to."),
  e("dns.answers.ttl", "DNS Answer TTL", "dns", "integer", "Time-to-live of the DNS answer in seconds."),
  e("dns.answers.type", "DNS Answer Type", "dns", "string", "Record type of a DNS answer.", { sampleValues: ["A", "CNAME", "TXT"] }),
  e("dns.header_flags", "DNS Header Flags", "dns", "array", "DNS header flags set on the transaction.", { sampleValues: ["RD", "RA", "AA"] }),
  e("dns.id", "DNS Transaction ID", "dns", "string", "Identifier shared by the DNS query and its response."),
  e("dns.op_code", "DNS Opcode", "dns", "string", "DNS operation code.", { sampleValues: ["QUERY", "UPDATE"] }),
  e("dns.question.class", "DNS Question Class", "dns", "string", "Class of the DNS question.", { sampleValues: ["IN"] }),
  e("dns.question.name", "DNS Query Name", "dns", "string", "Domain name being queried.", { cimFieldName: "query" }),
  e("dns.question.registered_domain", "DNS Registered Domain", "dns", "string", "Highest registered domain of the query name."),
  e("dns.question.subdomain", "DNS Subdomain", "dns", "string", "Subdomain portion of the query name."),
  e("dns.question.top_level_domain", "DNS Query TLD", "dns", "string", "Effective top-level domain of the query name."),
  e("dns.question.type", "DNS Query Type", "dns", "string", "Record type being queried.", { cimFieldName: "query_type", sampleValues: ["A", "AAAA", "MX", "TXT", "CNAME"] }),
  e("dns.resolved_ip", "DNS Resolved IPs", "dns", "array", "IP addresses found in the A/AAAA answers."),
  e("dns.response_code", "DNS Response Code", "dns", "string", "DNS response code.", { cimFieldName: "reply_code", sampleValues: ["NOERROR", "NXDOMAIN", "SERVFAIL"] }),
  e("dns.type", "DNS Message Type", "dns", "string", "Whether the event is a DNS query or answer.", { sampleValues: ["query", "answer"] }),

  // ── HTTP ───────────────────────────────────────────────────────────────────
  e("http.request.body.bytes", "HTTP Request Body Bytes", "http", "integer", "Size of the HTTP request body in bytes.", { cimFieldName: "bytes_out" }),
  e("http.request.body.content", "HTTP Request Body", "http", "string", "Full body of the HTTP request."),
  e("http.request.bytes", "HTTP Request Bytes", "http", "integer", "Total size of the HTTP request in bytes."),
  e("http.request.id", "HTTP Request ID", "http", "string", "Request identifier passed in a header (X-Request-ID)."),
  e("http.request.method", "HTTP Method", "http", "string", "HTTP request method.", { cimFieldName: "http_method", sampleValues: ["GET", "POST", "PUT", "DELETE"] }),
  e("http.request.mime_type", "HTTP Request MIME Type", "http", "string", "MIME type of the request body."),
  e("http.request.referrer", "HTTP Referrer", "http", "string", "Referrer header of the HTTP request.", { cimFieldName: "http_referrer" }),
  e("http.response.body.bytes", "HTTP Response Body Bytes", "http", "integer", "Size of the HTTP response body in bytes.", { cimFieldName: "bytes_in" }),
  e("http.response.body.content", "HTTP Response Body", "http", "string", "Full body of the HTTP response."),
  e("http.response.bytes", "HTTP Response Bytes", "http", "integer", "Total size of the HTTP response in bytes."),
  e("http.response.mime_type", "HTTP Response MIME Type", "http", "string", "MIME type of the response body."),
  e("http.response.status_code", "HTTP Status Code", "http", "integer", "HTTP response status code.", { cimFieldName: "status", sampleValues: [200, 404, 500, 403] }),
  e("http.version", "HTTP Version", "http", "string", "HTTP version of the transaction.", { sampleValues: ["1.1", "2"] }),

  // ── URL ────────────────────────────────────────────────────────────────────
  e("url.domain", "URL Domain", "http", "string", "Domain of the URL.", { cimFieldName: "url_domain" }),
  e("url.extension", "URL Extension", "http", "string", "File extension from the URL path.", { sampleValues: ["php", "js", "exe"] }),
  e("url.fragment", "URL Fragment", "http", "string", "Fragment (after #) of the URL."),
  e("url.full", "Full URL", "http", "string", "Complete URL of the request.", { format: "url", cimFieldName: "url" }),
  e("url.original", "Original URL", "http", "string", "Unmodified URL as it appeared in the event.", { format: "url" }),
  e("url.password", "URL Password", "http", "string", "Password embedded in the URL, if any."),
  e("url.path", "URL Path", "http", "string", "Path component of the URL.", { cimFieldName: "url_path" }),
  e("url.port", "URL Port", "http", "integer", "Port extracted from the URL."),
  e("url.query", "URL Query", "http", "string", "Query string of the URL."),
  e("url.registered_domain", "URL Registered Domain", "http", "string", "Highest registered domain of the URL."),
  e("url.scheme", "URL Scheme", "http", "string", "Scheme of the URL.", { sampleValues: ["https", "http", "ftp"] }),
  e("url.subdomain", "URL Subdomain", "http", "string", "Subdomain portion of the URL's domain."),
  e("url.top_level_domain", "URL TLD", "http", "string", "Effective top-level domain of the URL."),
  e("url.username", "URL Username", "http", "string", "Username embedded in the URL, if any."),

  // ── User agent ─────────────────────────────────────────────────────────────
  e("user_agent.device.name", "UA Device Name", "http", "string", "Device name parsed from the user agent.", { sampleValues: ["iPhone", "Mac"] }),
  e("user_agent.name", "UA Browser Name", "http", "string", "Browser or client name parsed from the user agent.", { sampleValues: ["Chrome", "curl"] }),
  e("user_agent.original", "User Agent", "http", "string", "Original unparsed user agent string.", { cimFieldName: "http_user_agent" }),
  e("user_agent.os.family", "UA OS Family", "http", "string", "OS family parsed from the user agent."),
  e("user_agent.os.full", "UA OS Full Name", "http", "string", "Full OS name and version parsed from the user agent."),
  e("user_agent.os.name", "UA OS Name", "http", "string", "OS name parsed from the user agent."),
  e("user_agent.os.version", "UA OS Version", "http", "string", "OS version parsed from the user agent."),
  e("user_agent.version", "UA Browser Version", "http", "string", "Browser or client version parsed from the user agent."),

  // ── TLS ────────────────────────────────────────────────────────────────────
  e("tls.cipher", "TLS Cipher", "tls", "string", "Cipher suite negotiated for the connection.", { cimFieldName: "ssl_cipher", sampleValues: ["TLS_AES_128_GCM_SHA256"] }),
  e("tls.client.certificate", "TLS Client Certificate", "tls", "string", "PEM certificate offered by the client, base64-encoded."),
  e("tls.client.hash.md5", "TLS Client Cert MD5", "tls", "string", "MD5 fingerprint of the client certificate."),
  e("tls.client.hash.sha1", "TLS Client Cert SHA1", "tls", "string", "SHA-1 fingerprint of the client certificate."),
  e("tls.client.hash.sha256", "TLS Client Cert SHA256", "tls", "string", "SHA-256 fingerprint of the client certificate."),
  e("tls.client.issuer", "TLS Client Cert Issuer", "tls", "string", "Distinguished name of the client certificate issuer."),
  e("tls.client.ja3", "JA3 Fingerprint", "tls", "string", "JA3 hash of the TLS client hello."),
  e("tls.client.not_after", "TLS Client Cert Expiry", "tls", "datetime", "Expiry date of the client certificate."),
  e("tls.client.not_before", "TLS Client Cert Valid From", "tls", "datetime", "Start of validity of the client certificate."),
  e("tls.client.server_name", "TLS SNI", "tls", "string", "Server name indication sent by the client.", { cimFieldName: "ssl_name" }),
  e("tls.client.subject", "TLS Client Cert Subject", "tls", "string", "Distinguished name of the client certificate subject."),
  e("tls.client.supported_ciphers", "TLS Offered Ciphers", "tls", "array", "Cipher suites offered by the client."),
  e("tls.curve", "TLS Curve", "tls", "string", "Elliptic curve negotiated for the connection.", { sampleValues: ["x25519", "secp256r1"] }),
  e("tls.established", "TLS Established", "tls", "boolean", "Whether the TLS handshake completed successfully."),
  e("tls.next_protocol", "TLS Next Protocol", "tls", "string", "Protocol negotiated via ALPN.", { sampleValues: ["h2", "http/1.1"] }),
  e("tls.resumed", "TLS Resumed", "tls", "boolean", "Whether the session resumed a previous TLS session."),
  e("tls.server.certificate", "TLS Server Certificate", "tls", "string", "PEM certificate presented by the server, base64-encoded."),
  e("tls.server.hash.md5", "TLS Server Cert MD5", "tls", "string", "MD5 fingerprint of the server certificate."),
  e("tls.server.hash.sha1", "TLS Server Cert SHA1", "tls", "string", "SHA-1 fingerprint of the server certificate."),
  e("tls.server.hash.sha256", "TLS Server Cert SHA256", "tls", "string", "SHA-256 fingerprint of the server certificate."),
  e("tls.server.issuer", "TLS Server Cert Issuer", "tls", "string", "Distinguished name of the server certificate issuer.", { cimFieldName: "ssl_issuer" }),
  e("tls.server.ja3s", "JA3S Fingerprint", "tls", "string", "JA3S hash of the TLS server hello."),
  e("tls.server.not_after", "TLS Server Cert Expiry", "tls", "datetime", "Expiry date of the server certificate.", { cimFieldName: "ssl_end_time" }),
  e("tls.server.not_before", "TLS Server Cert Valid From", "tls", "datetime", "Start of validity of the server certificate.", { cimFieldName: "ssl_start_time" }),
  e("tls.server.subject", "TLS Server Cert Subject", "tls", "string", "Distinguished name of the server certificate subject.", { cimFieldName: "ssl_subject" }),
  e("tls.version", "TLS Version", "tls", "string", "TLS version negotiated for the connection.", { cimFieldName: "ssl_version", sampleValues: ["1.2", "1.3"] }),
  e("tls.version_protocol", "TLS Protocol Name", "tls", "string", "Normalized protocol name of the connection.", { sampleValues: ["tls", "ssl"] }),

  // ── X.509 certificates ─────────────────────────────────────────────────────
  e("x509.alternative_names", "Cert Alternative Names", "tls", "array", "Subject alternative names of the certificate."),
  e("x509.issuer.common_name", "Cert Issuer CN", "tls", "string", "Common name of the certificate issuer."),
  e("x509.issuer.country", "Cert Issuer Country", "tls", "string", "Country of the certificate issuer."),
  e("x509.issuer.organization", "Cert Issuer Organization", "tls", "string", "Organization of the certificate issuer."),
  e("x509.not_after", "Cert Expiry", "tls", "datetime", "Expiry date of the certificate."),
  e("x509.not_before", "Cert Valid From", "tls", "datetime", "Start of validity of the certificate."),
  e("x509.public_key_algorithm", "Cert Key Algorithm", "tls", "string", "Public key algorithm of the certificate.", { sampleValues: ["RSA", "ECDSA"] }),
  e("x509.public_key_size", "Cert Key Size", "tls", "integer", "Public key size in bits."),
  e("x509.serial_number", "Cert Serial Number", "tls", "string", "Serial number of the certificate."),
  e("x509.signature_algorithm", "Cert Signature Algorithm", "tls", "string", "Signature algorithm of the certificate.", { sampleValues: ["SHA256-RSA"] }),
  e("x509.subject.common_name", "Cert Subject CN", "tls", "string", "Common name of the certificate subject."),
  e("x509.subject.country", "Cert Subject Country", "tls", "string", "Country of the certificate subject."),
  e("x509.subject.organization", "Cert Subject Organization", "tls", "string", "Organization of the certificate subject."),

  // ── Email ──────────────────────────────────────────────────────────────────
  e("email.attachments.file.extension", "Attachment Extension", "email", "string", "File extension of an email attachment."),
  e("email.attachments.file.hash.sha256", "Attachment SHA256", "email", "string", "SHA-256 hash of an email attachment."),
  e("email.attachments.file.mime_type", "Attachment MIME Type", "email", "string", "MIME type of an email attachment."),
  e("email.attachments.file.name", "Attachment Name", "email", "array", "File names of email attachments.", { cimFieldName: "file_name" }),
  e("email.attachments.file.size", "Attachment Size", "email", "integer", "Size of an email attachment in bytes."),
  e("email.bcc.address", "Email BCC", "email", "array", "BCC recipient addresses.", { format: "email" }),
  e("email.cc.address", "Email CC", "email", "array", "CC recipient addresses.", { format: "email" }),
  e("email.content_type", "Email Content Type", "email", "string", "MIME content type of the message body."),
  e("email.delivery_timestamp", "Email Delivered", "email", "datetime", "Time the message was delivered to the recipient."),
  e("email.direction", "Email Direction", "email", "string", "Direction of the message relative to the organization.", { sampleValues: ["inbound", "outbound", "internal"] }),
  e("email.from.address", "Email From", "email", "array", "Sender address from the From header (stored as a list, like To).", { format: "email", cimFieldName: "src_user" }),
  e("email.local_id", "Email Local ID", "email", "string", "Identifier assigned to the message by the mail system."),
  e("email.message_id", "Email Message ID", "email", "string", "Message-ID header of the email.", { cimFieldName: "message_id" }),
  e("email.origination_timestamp", "Email Sent", "email", "datetime", "Date header — when the message was composed/sent."),
  e("email.reply_to.address", "Email Reply-To", "email", "array", "Reply-To addresses of the message.", { format: "email" }),
  e("email.sender.address", "Email Envelope Sender", "email", "string", "SMTP envelope sender (MAIL FROM).", { format: "email" }),
  e("email.subject", "Email Subject", "email", "string", "Subject line of the message.", { cimFieldName: "subject" }),
  e("email.to.address", "Email To", "email", "array", "Recipient addresses from the To header.", { format: "email", cimFieldName: "recipient" }),
  e("email.x_mailer", "Email X-Mailer", "email", "string", "Mail client that composed the message (X-Mailer header)."),

  // ── Cloud ──────────────────────────────────────────────────────────────────
  e("cloud.account.id", "Cloud Account ID", "cloud", "string", "Cloud account or subscription identifier.", { sampleValues: ["123456789012"] }),
  e("cloud.account.name", "Cloud Account Name", "cloud", "string", "Cloud account or subscription name."),
  e("cloud.availability_zone", "Availability Zone", "cloud", "string", "Availability zone the resource runs in.", { sampleValues: ["us-east-1a"] }),
  e("cloud.instance.id", "Cloud Instance ID", "cloud", "string", "Instance identifier of the cloud host.", { sampleValues: ["i-0abc123def456"] }),
  e("cloud.instance.name", "Cloud Instance Name", "cloud", "string", "Instance name of the cloud host."),
  e("cloud.machine.type", "Cloud Machine Type", "cloud", "string", "Machine type/size of the cloud host.", { sampleValues: ["t3.medium", "Standard_D2s_v3"] }),
  e("cloud.project.id", "Cloud Project ID", "cloud", "string", "Project identifier (GCP project, Azure resource group)."),
  e("cloud.project.name", "Cloud Project Name", "cloud", "string", "Project name the resource belongs to."),
  e("cloud.provider", "Cloud Provider", "cloud", "string", "Cloud provider of the resource.", { sampleValues: ["aws", "azure", "gcp"] }),
  e("cloud.region", "Cloud Region", "cloud", "string", "Region the resource runs in.", { sampleValues: ["us-east-1", "westeurope"] }),
  e("cloud.service.name", "Cloud Service Name", "cloud", "string", "Cloud service that emitted the event.", { sampleValues: ["ec2", "s3", "lambda"] }),
  e("cloud.origin.account.id", "Origin Cloud Account", "cloud", "string", "Cloud account the request originated from (cross-account activity)."),
  e("cloud.origin.provider", "Origin Cloud Provider", "cloud", "string", "Cloud provider the request originated from."),
  e("cloud.origin.region", "Origin Cloud Region", "cloud", "string", "Cloud region the request originated from."),
  e("cloud.target.account.id", "Target Cloud Account", "cloud", "string", "Cloud account the request targeted (cross-account activity)."),
  e("cloud.target.provider", "Target Cloud Provider", "cloud", "string", "Cloud provider the request targeted."),
  e("cloud.target.region", "Target Cloud Region", "cloud", "string", "Cloud region the request targeted."),
  e("faas.coldstart", "Function Cold Start", "cloud", "boolean", "Whether the serverless function invocation was a cold start."),
  e("faas.execution", "Function Execution ID", "cloud", "string", "Invocation identifier of the serverless function execution."),
  e("faas.id", "Function ID", "cloud", "string", "Unique identifier (ARN/resource ID) of the serverless function."),
  e("faas.name", "Function Name", "cloud", "string", "Name of the serverless function."),
  e("faas.trigger.type", "Function Trigger Type", "cloud", "string", "Trigger type of the function invocation.", { sampleValues: ["http", "pubsub", "timer"] }),
  e("faas.version", "Function Version", "cloud", "string", "Version of the serverless function."),

  // ── Container ──────────────────────────────────────────────────────────────
  e("container.cpu.usage", "Container CPU Usage", "container", "float", "CPU utilization of the container as a 0-1 fraction."),
  e("container.disk.read.bytes", "Container Disk Read Bytes", "container", "integer", "Bytes read from disk by the container."),
  e("container.disk.write.bytes", "Container Disk Write Bytes", "container", "integer", "Bytes written to disk by the container."),
  e("container.id", "Container ID", "container", "string", "Unique identifier of the container."),
  e("container.image.hash.all", "Container Image Digests", "container", "array", "Digests of the container image."),
  e("container.image.name", "Container Image", "container", "string", "Name of the container image.", { sampleValues: ["nginx", "redis"] }),
  e("container.image.tag", "Container Image Tag", "container", "array", "Tags of the container image.", { sampleValues: [["latest"], ["1.25-alpine"]] }),
  e("container.labels", "Container Labels", "container", "object", "Labels attached to the container."),
  e("container.memory.usage", "Container Memory Usage", "container", "float", "Memory utilization of the container as a 0-1 fraction."),
  e("container.name", "Container Name", "container", "string", "Name of the container."),
  e("container.network.egress.bytes", "Container Egress Bytes", "container", "integer", "Bytes sent by the container."),
  e("container.network.ingress.bytes", "Container Ingress Bytes", "container", "integer", "Bytes received by the container."),
  e("container.runtime", "Container Runtime", "container", "string", "Runtime managing the container.", { sampleValues: ["containerd", "docker", "cri-o"] }),
  e("container.security_context.privileged", "Container Privileged", "container", "boolean", "Whether the container runs in privileged mode."),

  // ── Orchestrator (Kubernetes and friends) ──────────────────────────────────
  e("orchestrator.api_version", "Orchestrator API Version", "orchestrator", "string", "API version of the orchestrator object.", { sampleValues: ["v1", "apps/v1"] }),
  e("orchestrator.cluster.id", "Cluster ID", "orchestrator", "string", "Unique identifier of the cluster."),
  e("orchestrator.cluster.name", "Cluster Name", "orchestrator", "string", "Name of the cluster."),
  e("orchestrator.cluster.url", "Cluster URL", "orchestrator", "string", "API server URL of the cluster.", { format: "url" }),
  e("orchestrator.cluster.version", "Cluster Version", "orchestrator", "string", "Version of the cluster control plane."),
  e("orchestrator.namespace", "Namespace", "orchestrator", "string", "Namespace the action targeted.", { sampleValues: ["default", "kube-system"] }),
  e("orchestrator.organization", "Orchestrator Organization", "orchestrator", "string", "Organization affected by the event."),
  e("orchestrator.resource.annotation", "Resource Annotations", "orchestrator", "array", "Annotations on the resource the action targeted."),
  e("orchestrator.resource.id", "Resource ID", "orchestrator", "string", "Unique identifier of the resource the action targeted."),
  e("orchestrator.resource.ip", "Resource IPs", "orchestrator", "array", "IP addresses assigned to the resource (e.g. pod IPs)."),
  e("orchestrator.resource.label", "Resource Labels", "orchestrator", "array", "Labels on the resource the action targeted."),
  e("orchestrator.resource.name", "Resource Name", "orchestrator", "string", "Name of the resource the action targeted."),
  e("orchestrator.resource.parent.type", "Resource Parent Type", "orchestrator", "string", "Type of the resource's parent.", { sampleValues: ["DaemonSet", "Deployment"] }),
  e("orchestrator.resource.type", "Resource Type", "orchestrator", "string", "Type of the resource the action targeted.", { sampleValues: ["pod", "service", "configmap"] }),
  e("orchestrator.type", "Orchestrator Type", "orchestrator", "string", "Orchestration platform.", { sampleValues: ["kubernetes", "nomad"] }),

  // ── Threat intelligence ────────────────────────────────────────────────────
  e("threat.feed.description", "Threat Feed Description", "threat", "string", "Description of the threat feed the indicator came from."),
  e("threat.feed.name", "Threat Feed Name", "threat", "string", "Name of the threat feed the indicator came from."),
  e("threat.feed.reference", "Threat Feed Reference", "threat", "string", "Reference URL of the threat feed.", { format: "url" }),
  e("threat.framework", "Threat Framework", "threat", "string", "Threat framework used to classify the event.", { sampleValues: ["MITRE ATT&CK"] }),
  e("threat.group.alias", "Threat Group Aliases", "threat", "array", "Alternate names of the attack group.", { sampleValues: [["APT29", "Cozy Bear"]] }),
  e("threat.group.id", "Threat Group ID", "threat", "string", "Identifier of the attack group.", { sampleValues: ["G0016"] }),
  e("threat.group.name", "Threat Group Name", "threat", "string", "Name of the attack group."),
  e("threat.group.reference", "Threat Group Reference", "threat", "string", "Reference URL describing the attack group.", { format: "url" }),
  e("threat.indicator.confidence", "Indicator Confidence", "threat", "string", "Confidence rating of the indicator.", { sampleValues: ["High", "Medium", "Low"] }),
  e("threat.indicator.description", "Indicator Description", "threat", "string", "Description of the threat indicator."),
  e("threat.indicator.domain", "Threat Domain", "threat", "string", "Domain-name indicator from threat intelligence."),
  e("threat.indicator.email.address", "Threat Email Address", "threat", "string", "Email-address indicator from threat intelligence.", { format: "email" }),
  e("threat.indicator.file.hash.md5", "Threat File MD5", "threat", "string", "MD5 hash indicator from threat intelligence."),
  e("threat.indicator.file.hash.sha1", "Threat File SHA1", "threat", "string", "SHA-1 hash indicator from threat intelligence."),
  e("threat.indicator.file.hash.sha256", "Threat File SHA256", "threat", "string", "SHA-256 hash indicator from threat intelligence."),
  e("threat.indicator.file.name", "Threat File Name", "threat", "string", "File-name indicator from threat intelligence."),
  e("threat.indicator.file.size", "Threat File Size", "threat", "integer", "Size in bytes of the file the indicator describes."),
  e("threat.indicator.first_seen", "Indicator First Seen", "threat", "datetime", "When the indicator was first reported."),
  e("threat.indicator.ip", "Threat IP", "threat", "ip", "IP-address indicator from threat intelligence.", { format: "ip" }),
  e("threat.indicator.last_seen", "Indicator Last Seen", "threat", "datetime", "When the indicator was last reported."),
  e("threat.indicator.marking.tlp", "Indicator TLP Marking", "threat", "string", "Traffic Light Protocol sharing marking of the indicator.", { sampleValues: ["WHITE", "GREEN", "AMBER", "RED"] }),
  e("threat.indicator.modified_at", "Indicator Modified", "threat", "datetime", "When the indicator was last updated."),
  e("threat.indicator.name", "Indicator Name", "threat", "string", "Display name of the indicator."),
  e("threat.indicator.port", "Threat Port", "threat", "integer", "Port associated with the indicator."),
  e("threat.indicator.provider", "Indicator Provider", "threat", "string", "Provider that reported the indicator."),
  e("threat.indicator.reference", "Indicator Reference", "threat", "string", "Reference URL with details of the indicator.", { format: "url" }),
  e("threat.indicator.sightings", "Indicator Sightings", "threat", "integer", "Number of times the indicator was sighted."),
  e("threat.indicator.type", "Indicator Type", "threat", "string", "Type of the threat indicator.", { sampleValues: ["ipv4-addr", "domain-name", "file", "url"] }),
  e("threat.indicator.url.full", "Threat URL", "threat", "string", "URL indicator from threat intelligence.", { format: "url" }),
  e("threat.software.alias", "Threat Software Aliases", "threat", "array", "Alternate names of the attack software."),
  e("threat.software.id", "Threat Software ID", "threat", "string", "Identifier of the attack software.", { sampleValues: ["S0154"] }),
  e("threat.software.name", "Threat Software Name", "threat", "string", "Name of the malware or tool.", { sampleValues: ["Cobalt Strike", "Mimikatz"] }),
  e("threat.software.platforms", "Threat Software Platforms", "threat", "array", "Platforms the attack software targets."),
  e("threat.software.type", "Threat Software Type", "threat", "string", "Type of the attack software.", { sampleValues: ["Malware", "Tool"] }),
  e("threat.tactic.id", "MITRE Tactic ID", "threat", "string", "MITRE ATT&CK tactic identifier.", { sampleValues: ["TA0002"] }),
  e("threat.tactic.name", "MITRE Tactic", "threat", "string", "MITRE ATT&CK tactic name.", { sampleValues: ["Execution", "Lateral Movement"] }),
  e("threat.tactic.reference", "MITRE Tactic Reference", "threat", "string", "Reference URL of the ATT&CK tactic.", { format: "url" }),
  e("threat.technique.id", "MITRE Technique ID", "threat", "string", "MITRE ATT&CK technique identifier.", { sampleValues: ["T1059"] }),
  e("threat.technique.name", "MITRE Technique", "threat", "string", "MITRE ATT&CK technique name."),
  e("threat.technique.reference", "MITRE Technique Reference", "threat", "string", "Reference URL of the ATT&CK technique.", { format: "url" }),
  e("threat.technique.subtechnique.id", "MITRE Sub-technique ID", "threat", "string", "MITRE ATT&CK sub-technique identifier.", { sampleValues: ["T1059.001"] }),
  e("threat.technique.subtechnique.name", "MITRE Sub-technique", "threat", "string", "MITRE ATT&CK sub-technique name."),
  e("related.hash", "Related Hashes", "threat", "array", "All hashes seen on the event, for pivoting."),
  e("related.hosts", "Related Hosts", "threat", "array", "All hostnames seen on the event, for pivoting."),
  e("related.ip", "Related IPs", "threat", "array", "All IP addresses seen on the event, for pivoting."),
  e("related.user", "Related Users", "threat", "array", "All usernames seen on the event, for pivoting."),

  // ── Vulnerability ──────────────────────────────────────────────────────────
  e("vulnerability.category", "Vulnerability Category", "vulnerability", "array", "Categories of the vulnerability.", { sampleValues: [["Firewall"]] }),
  e("vulnerability.classification", "Vulnerability Classification", "vulnerability", "string", "Classification scheme of the vulnerability.", { sampleValues: ["CVSS"] }),
  e("vulnerability.description", "Vulnerability Description", "vulnerability", "string", "Description of the vulnerability."),
  e("vulnerability.enumeration", "Vulnerability Enumeration", "vulnerability", "string", "Identifier scheme of the vulnerability.", { sampleValues: ["CVE"] }),
  e("vulnerability.id", "Vulnerability ID", "vulnerability", "string", "Identifier of the vulnerability.", { cimFieldName: "cve", sampleValues: ["CVE-2021-44228"] }),
  e("vulnerability.reference", "Vulnerability Reference", "vulnerability", "string", "Reference URL with details of the vulnerability.", { format: "url" }),
  e("vulnerability.report_id", "Vulnerability Report ID", "vulnerability", "string", "Identifier of the scan report that found the vulnerability."),
  e("vulnerability.scanner.vendor", "Vulnerability Scanner Vendor", "vulnerability", "string", "Vendor of the scanner that found the vulnerability.", { sampleValues: ["Tenable", "Qualys"] }),
  e("vulnerability.score.base", "CVSS Base Score", "vulnerability", "float", "CVSS base score of the vulnerability.", { cimFieldName: "cvss" }),
  e("vulnerability.score.environmental", "CVSS Environmental Score", "vulnerability", "float", "CVSS environmental score of the vulnerability."),
  e("vulnerability.score.temporal", "CVSS Temporal Score", "vulnerability", "float", "CVSS temporal score of the vulnerability."),
  e("vulnerability.score.version", "CVSS Version", "vulnerability", "string", "CVSS version used for the scores.", { sampleValues: ["3.1"] }),
  e("vulnerability.severity", "Vulnerability Severity", "vulnerability", "string", "Qualitative severity of the vulnerability.", { cimFieldName: "severity", sampleValues: ["Low", "Medium", "High", "Critical"] }),

  // ── Detection rule ─────────────────────────────────────────────────────────
  e("rule.author", "Rule Author", "system", "array", "Authors of the rule that generated the event."),
  e("rule.category", "Rule Category", "system", "string", "Category of the rule that generated the event."),
  e("rule.description", "Rule Description", "system", "string", "Description of the rule that generated the event."),
  e("rule.id", "Rule ID", "system", "string", "Identifier of the rule that generated the event.", { cimFieldName: "signature_id" }),
  e("rule.license", "Rule License", "system", "string", "License of the rule that generated the event."),
  e("rule.name", "Rule Name", "system", "string", "Name of the rule that generated the event.", { cimFieldName: "signature" }),
  e("rule.reference", "Rule Reference", "system", "string", "Reference URL of the rule that generated the event.", { format: "url" }),
  e("rule.ruleset", "Rule Ruleset", "system", "string", "Ruleset the rule belongs to."),
  e("rule.uuid", "Rule UUID", "system", "string", "Stable UUID of the rule across versions."),
  e("rule.version", "Rule Version", "system", "string", "Version of the rule that generated the event."),

  // ── Service / error / package / device ─────────────────────────────────────
  e("service.address", "Service Address", "system", "string", "Address the service is reachable at."),
  e("service.environment", "Service Environment", "system", "string", "Deployment environment of the service.", { sampleValues: ["production", "staging"] }),
  e("service.ephemeral_id", "Service Ephemeral ID", "system", "string", "Ephemeral identifier of the service instance."),
  e("service.id", "Service ID", "system", "string", "Unique identifier of the service."),
  e("service.name", "Service Name", "system", "string", "Name of the service the event belongs to."),
  e("service.node.name", "Service Node Name", "system", "string", "Name of the service node/instance."),
  e("service.state", "Service State", "system", "string", "Current state of the service."),
  e("service.type", "Service Type", "system", "string", "Type of the service.", { sampleValues: ["postgresql", "nginx", "elasticsearch"] }),
  e("service.version", "Service Version", "system", "string", "Version of the service."),
  e("error.code", "Error Code", "system", "string", "Error code the source reported for the event."),
  e("error.id", "Error ID", "system", "string", "Unique identifier of the error."),
  e("error.message", "Error Message", "system", "string", "Error message the source reported."),
  e("error.stack_trace", "Error Stack Trace", "system", "string", "Stack trace of the error."),
  e("error.type", "Error Type", "system", "string", "Type or class of the error."),
  e("package.architecture", "Package Architecture", "system", "string", "CPU architecture of the installed package."),
  e("package.checksum", "Package Checksum", "system", "string", "Checksum of the installed package."),
  e("package.description", "Package Description", "system", "string", "Description of the installed package."),
  e("package.install_scope", "Package Install Scope", "system", "string", "Install scope of the package.", { sampleValues: ["global", "user"] }),
  e("package.installed", "Package Installed", "system", "datetime", "Time the package was installed."),
  e("package.license", "Package License", "system", "string", "License of the installed package."),
  e("package.name", "Package Name", "system", "string", "Name of the installed package."),
  e("package.path", "Package Path", "system", "string", "Install path of the package."),
  e("package.reference", "Package Reference", "system", "string", "Home page or reference URL of the package.", { format: "url" }),
  e("package.size", "Package Size", "system", "integer", "Size of the installed package in bytes."),
  e("package.type", "Package Type", "system", "string", "Packaging type.", { sampleValues: ["deb", "rpm", "npm"] }),
  e("package.version", "Package Version", "system", "string", "Version of the installed package."),
  e("device.id", "Device ID", "device", "string", "Unique identifier of the end-user device."),
  e("device.manufacturer", "Device Manufacturer", "device", "string", "Manufacturer of the end-user device.", { sampleValues: ["Apple", "Samsung"] }),
  e("device.model.identifier", "Device Model ID", "device", "string", "Machine-readable model identifier of the device.", { sampleValues: ["iPhone16,1"] }),
  e("device.model.name", "Device Model Name", "device", "string", "Human-readable model name of the device.", { sampleValues: ["iPhone 15 Pro"] }),

  // ── Windows event log (winlogbeat convention) ──────────────────────────────
  x("winlog.activity_id", "Windows Activity ID", "system", "string", "Activity GUID correlating related Windows events."),
  x("winlog.channel", "Windows Channel", "system", "string", "Windows event log channel.", { sampleValues: ["Security", "System", "Microsoft-Windows-Sysmon/Operational"] }),
  x("winlog.computer_name", "Windows Computer Name", "system", "string", "Computer that logged the Windows event.", { cimFieldName: "dvc_name" }),
  x("winlog.event_data", "Windows Event Data", "system", "object", "EventData payload of the Windows event."),
  x("winlog.event_id", "Windows Event ID", "system", "integer", "Windows event identifier (stored as a number).", { cimFieldName: "signature_id", sampleValues: ["4624", "4625", "4688"] }),
  x("winlog.keywords", "Windows Keywords", "system", "array", "Keywords of the Windows event.", { sampleValues: [["Audit Success"], ["Audit Failure"]] }),
  x("winlog.logon.id", "Windows Logon ID", "system", "string", "Logon session identifier of the Windows event."),
  x("winlog.logon.type", "Windows Logon Type", "system", "integer", "Numeric logon type of the Windows logon event.", { sampleValues: [2, 3, 10] }),
  // What server/logNormalizer.ts stores for a logon type — the flat winlogbeat-era
  // spellings the `logontype:` shortcut, PAYLOAD_FIELD_PATHS and ExNorm all read.
  x("winlog.logon_type", "Logon Type (stored)", "authentication", "integer", "Numeric Windows logon type as stored in the normalized document: 2 interactive, 3 network, 10 remote interactive.", { sampleValues: [2, 3, 10] }),
  x("winlog.logon_type_name", "Logon Type Name", "authentication", "string", "The Windows logon type spelled out, derived from the number.", { sampleValues: ["Interactive", "Network", "RemoteInteractive"] }),
  x("winlog.opcode", "Windows Opcode", "system", "string", "Opcode of the Windows event."),
  x("winlog.process.pid", "Windows Logging Process ID", "system", "integer", "PID of the process that logged the Windows event."),
  x("winlog.process.thread.id", "Windows Logging Thread ID", "system", "integer", "Thread ID of the process that logged the Windows event."),
  x("winlog.provider_guid", "Windows Provider GUID", "system", "string", "GUID of the Windows event provider."),
  x("winlog.provider_name", "Windows Provider Name", "system", "string", "Name of the Windows event provider.", { sampleValues: ["Microsoft-Windows-Security-Auditing"] }),
  x("winlog.record_id", "Windows Record ID", "system", "integer", "Record number of the event in the Windows log (stored as a number)."),
  x("winlog.task", "Windows Task", "system", "string", "Task category of the Windows event."),
  x("winlog.user.identifier", "Windows User SID", "system", "string", "Security identifier (SID) on the Windows event."),
  x("winlog.user.name", "Windows User Name", "system", "string", "Account name on the Windows event."),
  x("winlog.version", "Windows Event Version", "system", "integer", "Version of the Windows event schema."),

  // ── Database activity (OTel semantic convention) ───────────────────────────
  x("database.instance", "Database Instance", "database", "string", "Instance name of the database the statement ran on."),
  x("database.name", "Database Name", "database", "string", "Name of the database accessed.", { cimFieldName: "object" }),
  x("database.operation", "Database Operation", "database", "string", "Operation performed on the database.", { sampleValues: ["SELECT", "INSERT", "DROP"] }),
  x("database.query", "Database Query", "database", "string", "Statement text that was executed.", { cimFieldName: "query" }),
  x("database.response.status_code", "Database Status Code", "database", "string", "Status/error code the database returned."),
  x("database.rows_affected", "Database Rows Affected", "database", "integer", "Number of rows the statement affected."),
  x("database.system", "Database System", "database", "string", "Database product the statement ran on.", { sampleValues: ["postgresql", "mysql", "mssql", "oracle"] }),
  x("database.user", "Database User", "database", "string", "Database account the statement ran as.", { cimFieldName: "user" }),

  // ── Client / Server geo, AS, NAT and identity (wave 2) ─────────────────────
  e("client.geo.city_name", "Client City", "geo", "string", "City of the client IP's geolocation."),
  e("client.geo.continent_code", "Client Continent Code", "geo", "string", "Two-letter continent code of the client."),
  e("client.geo.continent_name", "Client Continent", "geo", "string", "Continent of the client IP's geolocation."),
  e("client.geo.country_iso_code", "Client Country Code", "geo", "string", "ISO country code of the client."),
  e("client.geo.country_name", "Client Country", "geo", "string", "Country of the client IP's geolocation."),
  e("client.geo.location", "Client Location", "geo", "object", "Latitude/longitude of the client IP's geolocation."),
  e("client.geo.name", "Client Locality Name", "geo", "string", "User-defined description of the client location."),
  e("client.geo.postal_code", "Client Postal Code", "geo", "string", "Postal code of the client IP's geolocation."),
  e("client.geo.region_iso_code", "Client Region Code", "geo", "string", "ISO region code of the client."),
  e("client.geo.region_name", "Client Region", "geo", "string", "Region (state/province) of the client IP's geolocation."),
  e("client.geo.timezone", "Client Timezone", "geo", "string", "Timezone of the client IP's geolocation."),
  e("server.geo.city_name", "Server City", "geo", "string", "City of the server IP's geolocation."),
  e("server.geo.continent_code", "Server Continent Code", "geo", "string", "Two-letter continent code of the server."),
  e("server.geo.continent_name", "Server Continent", "geo", "string", "Continent of the server IP's geolocation."),
  e("server.geo.country_iso_code", "Server Country Code", "geo", "string", "ISO country code of the server."),
  e("server.geo.country_name", "Server Country", "geo", "string", "Country of the server IP's geolocation."),
  e("server.geo.location", "Server Location", "geo", "object", "Latitude/longitude of the server IP's geolocation."),
  e("server.geo.name", "Server Locality Name", "geo", "string", "User-defined description of the server location."),
  e("server.geo.postal_code", "Server Postal Code", "geo", "string", "Postal code of the server IP's geolocation."),
  e("server.geo.region_iso_code", "Server Region Code", "geo", "string", "ISO region code of the server."),
  e("server.geo.region_name", "Server Region", "geo", "string", "Region (state/province) of the server IP's geolocation."),
  e("server.geo.timezone", "Server Timezone", "geo", "string", "Timezone of the server IP's geolocation."),
  e("client.as.number", "Client AS Number", "network", "integer", "Autonomous system number of the client."),
  e("client.as.organization.name", "Client AS Organization", "network", "string", "Organization operating the client autonomous system."),
  e("server.as.number", "Server AS Number", "network", "integer", "Autonomous system number of the server."),
  e("server.as.organization.name", "Server AS Organization", "network", "string", "Organization operating the server autonomous system."),
  e("client.nat.port", "Client NAT Port", "network", "integer", "Post-NAT translated client port."),
  e("server.nat.port", "Server NAT Port", "network", "integer", "Pre-NAT server port as seen by the client."),
  e("client.registered_domain", "Client Registered Domain", "network", "string", "Highest registered domain of the client."),
  e("client.subdomain", "Client Subdomain", "network", "string", "Subdomain portion of the client domain."),
  e("client.top_level_domain", "Client TLD", "network", "string", "Effective top-level domain of the client."),
  e("server.registered_domain", "Server Registered Domain", "network", "string", "Highest registered domain of the server."),
  e("server.subdomain", "Server Subdomain", "network", "string", "Subdomain portion of the server domain."),
  e("server.top_level_domain", "Server TLD", "network", "string", "Effective top-level domain of the server."),
  e("client.user.id", "Client User ID", "user", "string", "Identifier of the user on the client side."),
  e("client.user.domain", "Client User Domain", "user", "string", "Directory domain of the user on the client side."),
  e("server.user.id", "Server User ID", "user", "string", "Identifier of the user on the server side."),
  e("server.user.domain", "Server User Domain", "user", "string", "Directory domain of the user on the server side."),
  e("source.user.full_name", "Source User Full Name", "user", "string", "Full display name of the user on the source side."),
  e("destination.user.full_name", "Destination User Full Name", "user", "string", "Full display name of the user on the destination side."),

  // ── Host / Observer geo, standalone OS, static risk (wave 2) ───────────────
  e("host.geo.city_name", "Host City", "geo", "string", "City of the host's geolocation."),
  e("host.geo.continent_code", "Host Continent Code", "geo", "string", "Two-letter continent code of the host."),
  e("host.geo.continent_name", "Host Continent", "geo", "string", "Continent of the host's geolocation."),
  e("host.geo.country_iso_code", "Host Country Code", "geo", "string", "ISO country code of the host."),
  e("host.geo.country_name", "Host Country", "geo", "string", "Country of the host's geolocation."),
  e("host.geo.location", "Host Location", "geo", "object", "Latitude/longitude of the host's geolocation."),
  e("host.geo.name", "Host Locality Name", "geo", "string", "User-defined description of the host location (e.g. data center)."),
  e("host.geo.postal_code", "Host Postal Code", "geo", "string", "Postal code of the host's geolocation."),
  e("host.geo.region_iso_code", "Host Region Code", "geo", "string", "ISO region code of the host."),
  e("host.geo.region_name", "Host Region", "geo", "string", "Region (state/province) of the host's geolocation."),
  e("host.geo.timezone", "Host Timezone", "geo", "string", "Timezone of the host's geolocation."),
  e("observer.geo.city_name", "Observer City", "geo", "string", "City of the observing device's geolocation."),
  e("observer.geo.continent_name", "Observer Continent", "geo", "string", "Continent of the observing device's geolocation."),
  e("observer.geo.country_iso_code", "Observer Country Code", "geo", "string", "ISO country code of the observing device."),
  e("observer.geo.country_name", "Observer Country", "geo", "string", "Country of the observing device's geolocation."),
  e("observer.geo.location", "Observer Location", "geo", "object", "Latitude/longitude of the observing device."),
  e("observer.geo.name", "Observer Locality Name", "geo", "string", "User-defined description of the observer location."),
  e("observer.geo.region_name", "Observer Region", "geo", "string", "Region (state/province) of the observing device."),
  e("observer.geo.timezone", "Observer Timezone", "geo", "string", "Timezone of the observing device's geolocation."),
  e("os.family", "OS Family (standalone)", "host", "string", "Operating system family, when not nested under a host."),
  e("os.full", "OS Full Name (standalone)", "host", "string", "Full OS name and version, when not nested under a host."),
  e("os.kernel", "OS Kernel (standalone)", "host", "string", "Kernel version, when not nested under a host."),
  e("os.name", "OS Name (standalone)", "host", "string", "Operating system name, when not nested under a host."),
  e("os.platform", "OS Platform (standalone)", "host", "string", "Operating system platform, when not nested under a host."),
  e("os.type", "OS Type (standalone)", "host", "string", "Broad OS classification, when not nested under a host."),
  e("os.version", "OS Version (standalone)", "host", "string", "Operating system version, when not nested under a host."),
  e("host.risk.static_level", "Host Static Risk Level", "host", "string", "Qualitative risk level from an external source (e.g. asset criticality)."),
  e("host.risk.static_score", "Host Static Risk Score", "host", "float", "Numeric risk score from an external source."),
  e("user.risk.static_level", "User Static Risk Level", "user", "string", "Qualitative user risk level from an external source (e.g. watchlist)."),
  e("user.risk.static_score", "User Static Risk Score", "user", "float", "Numeric user risk score from an external source."),

  // ── VLAN / interface detail (wave 2) ───────────────────────────────────────
  e("network.inner.vlan.id", "Inner VLAN ID", "network", "string", "Inner VLAN identifier for QinQ double-tagged traffic."),
  e("network.inner.vlan.name", "Inner VLAN Name", "network", "string", "Inner VLAN name for QinQ double-tagged traffic."),
  e("observer.ingress.interface.alias", "Ingress Interface Alias", "observer", "string", "Alias of the inbound interface (often the operator label)."),
  e("observer.ingress.interface.id", "Ingress Interface ID", "observer", "string", "Identifier of the inbound interface."),
  e("observer.ingress.vlan.id", "Ingress VLAN ID", "observer", "string", "VLAN identifier on the inbound side of the observer."),
  e("observer.egress.interface.alias", "Egress Interface Alias", "observer", "string", "Alias of the outbound interface (often the operator label)."),
  e("observer.egress.interface.id", "Egress Interface ID", "observer", "string", "Identifier of the outbound interface."),
  e("observer.egress.vlan.id", "Egress VLAN ID", "observer", "string", "VLAN identifier on the outbound side of the observer."),

  // ── Process internals: session lineage, TTY, I/O, ELF/Mach-O (wave 2) ──────
  e("process.entry_leader.entity_id", "Entry Leader Entity ID", "process", "string", "Entity ID of the entry-point process of the session (sshd, login, containerd-shim)."),
  e("process.entry_leader.name", "Entry Leader Name", "process", "string", "Name of the entry-point process of the session."),
  e("process.entry_leader.pid", "Entry Leader PID", "process", "integer", "PID of the entry-point process of the session."),
  e("process.entry_leader.start", "Entry Leader Start", "process", "datetime", "Start time of the entry-point process of the session."),
  e("process.entry_leader.entry_meta.type", "Session Entry Type", "process", "string", "How the session entered the host.", { sampleValues: ["sshd", "console", "container"] }),
  e("process.entry_leader.entry_meta.source.ip", "Session Entry Source IP", "process", "ip", "Remote IP the session entered the host from.", { format: "ip" }),
  e("process.group_leader.entity_id", "Group Leader Entity ID", "process", "string", "Entity ID of the process group leader."),
  e("process.group_leader.name", "Group Leader Name", "process", "string", "Name of the process group leader."),
  e("process.group_leader.pid", "Group Leader PID", "process", "integer", "PID of the process group leader."),
  e("process.tty.char_device.major", "TTY Device Major", "process", "integer", "Major number of the controlling TTY character device."),
  e("process.tty.char_device.minor", "TTY Device Minor", "process", "integer", "Minor number of the controlling TTY character device."),
  e("process.tty.rows", "TTY Rows", "process", "integer", "Row height of the controlling TTY."),
  e("process.tty.columns", "TTY Columns", "process", "integer", "Column width of the controlling TTY."),
  e("process.io.type", "Process I/O Type", "process", "string", "Type of captured process I/O.", { sampleValues: ["tty"] }),
  e("process.io.text", "Process I/O Text", "process", "string", "Captured process input/output text (terminal capture)."),
  e("process.elf.architecture", "Process ELF Architecture", "process", "string", "Machine architecture of the ELF executable.", { sampleValues: ["x86-64", "aarch64"] }),
  e("process.elf.byte_order", "Process ELF Byte Order", "process", "string", "Byte order of the ELF executable.", { sampleValues: ["little endian"] }),
  e("process.elf.cpu_type", "Process ELF CPU Type", "process", "string", "CPU type declared by the ELF header."),
  e("process.elf.telfhash", "Process telfhash", "process", "string", "telfhash symbol hash of the ELF executable (Linux imphash analogue)."),
  e("process.macho.symhash", "Process symhash", "process", "string", "Mach-O symbol hash of the executable (macOS imphash analogue)."),

  // ── File formats and download provenance (wave 2) ──────────────────────────
  e("file.elf.architecture", "File ELF Architecture", "file", "string", "Machine architecture of the ELF file."),
  e("file.elf.byte_order", "File ELF Byte Order", "file", "string", "Byte order of the ELF file."),
  e("file.elf.cpu_type", "File ELF CPU Type", "file", "string", "CPU type declared by the ELF header."),
  e("file.elf.telfhash", "File telfhash", "file", "string", "telfhash symbol hash of the ELF file."),
  e("file.macho.symhash", "File symhash", "file", "string", "Mach-O symbol hash of the file."),
  e("file.fork_name", "File Fork Name", "file", "string", "NTFS alternate data stream name (e.g. Zone.Identifier)."),
  e("file.origin_url", "File Origin URL", "file", "string", "URL the file was originally downloaded from (mark-of-the-web).", { format: "url" }),
  e("file.origin_referrer_url", "File Origin Referrer", "file", "string", "Referring page of the file's original download.", { format: "url" }),

  // ── Email attachment hashes (wave 2) ───────────────────────────────────────
  e("email.attachments.file.hash.md5", "Attachment MD5", "email", "string", "MD5 hash of an email attachment."),
  e("email.attachments.file.hash.sha1", "Attachment SHA1", "email", "string", "SHA-1 hash of an email attachment."),

  // ── Threat enrichment matches and indicator context (wave 2) ───────────────
  e("threat.enrichments", "Threat Enrichments", "threat", "array", "Indicator-match enrichment objects attached to the event."),
  e("threat.enrichments.matched.atomic", "Matched Atomic Value", "threat", "string", "The event value that matched a threat indicator."),
  e("threat.enrichments.matched.field", "Matched Field", "threat", "string", "The event field whose value matched a threat indicator."),
  e("threat.enrichments.matched.id", "Matched Indicator ID", "threat", "string", "Identifier of the indicator document that matched."),
  e("threat.enrichments.matched.index", "Matched Indicator Source", "threat", "string", "Source/index the matching indicator came from."),
  e("threat.enrichments.matched.type", "Matched Indicator Type", "threat", "string", "Type of the indicator that matched.", { sampleValues: ["indicator_match_rule"] }),
  e("threat.indicator.file.hash.sha512", "Threat File SHA512", "threat", "string", "SHA-512 hash indicator from threat intelligence."),
  e("threat.indicator.file.pe.imphash", "Threat File Imphash", "threat", "string", "Import-table hash indicator from threat intelligence."),
  e("threat.indicator.geo.country_iso_code", "Indicator Country Code", "threat", "string", "ISO country code associated with the indicator."),
  e("threat.indicator.as.number", "Indicator AS Number", "threat", "integer", "Autonomous system number associated with the indicator."),

  // ── Cloud origin/target detail, FaaS request (wave 2) ──────────────────────
  e("cloud.origin.availability_zone", "Origin Availability Zone", "cloud", "string", "Availability zone the request originated from."),
  e("cloud.origin.instance.id", "Origin Instance ID", "cloud", "string", "Instance the request originated from."),
  e("cloud.origin.service.name", "Origin Cloud Service", "cloud", "string", "Cloud service the request originated from."),
  e("cloud.target.availability_zone", "Target Availability Zone", "cloud", "string", "Availability zone the request targeted."),
  e("cloud.target.instance.id", "Target Instance ID", "cloud", "string", "Instance the request targeted."),
  e("cloud.target.service.name", "Target Cloud Service", "cloud", "string", "Cloud service the request targeted."),
  e("faas.trigger.request_id", "Function Trigger Request ID", "cloud", "string", "Request identifier of the trigger that invoked the function."),

  // ── Windows Security event_data (curated hunting set, wave 2) ──────────────
  // The 4624/4625/4688/4672/5140/7045/4698-family EventData attributes analysts
  // actually pivot on. winlogbeat leaves these under winlog.event_data.* rather
  // than mapping every one to ECS, so they are catalogued the same way.
  x("winlog.event_data.SubjectUserName", "Subject User Name", "authentication", "string", "Account that performed the action.", { cimFieldName: "src_user" }),
  x("winlog.event_data.SubjectDomainName", "Subject Domain", "authentication", "string", "Domain of the account that performed the action."),
  x("winlog.event_data.SubjectUserSid", "Subject User SID", "authentication", "string", "SID of the account that performed the action."),
  x("winlog.event_data.SubjectLogonId", "Subject Logon ID", "authentication", "string", "Logon session of the account that performed the action."),
  x("winlog.event_data.TargetUserName", "Target User Name", "authentication", "string", "Account the action was performed on (or logged on).", { cimFieldName: "user" }),
  x("winlog.event_data.TargetDomainName", "Target Domain", "authentication", "string", "Domain of the target account."),
  x("winlog.event_data.TargetUserSid", "Target User SID", "authentication", "string", "SID of the target account."),
  x("winlog.event_data.TargetLogonId", "Target Logon ID", "authentication", "string", "Logon session created for or affected by the action."),
  x("winlog.event_data.TargetServerName", "Target Server Name", "authentication", "string", "Server the credentials were used against (4648 explicit logon)."),
  x("winlog.event_data.LogonType", "Logon Type", "authentication", "string", "Numeric Windows logon type.", { sampleValues: ["2", "3", "10"] }),
  x("winlog.event_data.LogonProcessName", "Logon Process", "authentication", "string", "Trusted logon process that handled the logon.", { sampleValues: ["NtLmSsp", "Kerberos", "Advapi"] }),
  x("winlog.event_data.AuthenticationPackageName", "Authentication Package", "authentication", "string", "Authentication package used for the logon.", { sampleValues: ["NTLM", "Kerberos", "Negotiate"] }),
  x("winlog.event_data.WorkstationName", "Workstation Name", "authentication", "string", "Workstation the logon request came from.", { cimFieldName: "src_nt_host" }),
  x("winlog.event_data.IpAddress", "Logon Source IP", "authentication", "string", "Network address the logon request came from.", { cimFieldName: "src_ip" }),
  x("winlog.event_data.IpPort", "Logon Source Port", "authentication", "string", "Source port of the logon request."),
  x("winlog.event_data.Status", "Logon Status", "authentication", "string", "NTSTATUS of a failed logon.", { sampleValues: ["0xC000006D"] }),
  x("winlog.event_data.SubStatus", "Logon Sub-status", "authentication", "string", "Detailed NTSTATUS of a failed logon (wrong password vs no such user).", { sampleValues: ["0xC000006A", "0xC0000064"] }),
  x("winlog.event_data.FailureReason", "Logon Failure Reason", "authentication", "string", "Human-readable reason a logon failed."),
  x("winlog.event_data.ElevatedToken", "Elevated Token", "authentication", "string", "Whether the logon received an elevated (admin) token.", { sampleValues: ["%%1842", "%%1843"] }),
  x("winlog.event_data.TicketOptions", "Kerberos Ticket Options", "authentication", "string", "Requested Kerberos ticket flags (4768/4769)."),
  x("winlog.event_data.TicketEncryptionType", "Kerberos Encryption Type", "authentication", "string", "Encryption type of the Kerberos ticket — 0x17 (RC4) on a service ticket is the classic Kerberoasting tell.", { sampleValues: ["0x12", "0x17"] }),
  x("winlog.event_data.PreAuthType", "Kerberos Pre-auth Type", "authentication", "string", "Pre-authentication type of the Kerberos request (0 = none, the AS-REP roasting tell)."),
  x("winlog.event_data.ProcessName", "Event Process Path", "process", "string", "Full path of the process recorded on the event.", { cimFieldName: "process_path" }),
  x("winlog.event_data.NewProcessName", "New Process Path", "process", "string", "Full path of the newly created process (4688).", { cimFieldName: "process_path" }),
  x("winlog.event_data.ParentProcessName", "Parent Process Path", "process", "string", "Full path of the creating process (4688)."),
  x("winlog.event_data.CommandLine", "Event Command Line", "process", "string", "Command line recorded on the event (4688 with command-line auditing).", { cimFieldName: "process" }),
  x("winlog.event_data.ObjectName", "Object Name", "file", "string", "Name of the object that was accessed (file, key, or other securable)."),
  x("winlog.event_data.ObjectType", "Object Type", "file", "string", "Type of the accessed object.", { sampleValues: ["File", "Key", "SAM"] }),
  x("winlog.event_data.ObjectServer", "Object Server", "file", "string", "Subsystem that served the object access.", { sampleValues: ["Security"] }),
  x("winlog.event_data.ShareName", "Share Name", "file", "string", "Network share that was accessed (5140/5145).", { sampleValues: ["\\\\*\\ADMIN$", "\\\\*\\C$"] }),
  x("winlog.event_data.RelativeTargetName", "Share Relative Target", "file", "string", "File path accessed relative to the share (5145)."),
  x("winlog.event_data.ServiceName", "Service Name", "system", "string", "Name of the service that was installed or operated on (7045/4697).", { cimFieldName: "service" }),
  x("winlog.event_data.ServiceFileName", "Service File Name", "system", "string", "Binary path of the installed service (7045/4697).", { cimFieldName: "service_path" }),
  x("winlog.event_data.TaskName", "Scheduled Task Name", "system", "string", "Name of the scheduled task that was created or updated (4698/4702)."),
  x("winlog.event_data.TaskContent", "Scheduled Task Content", "system", "string", "XML definition of the scheduled task (4698/4702)."),
  x("winlog.event_data.PrivilegeList", "Privilege List", "system", "string", "Privileges assigned at logon or used by the operation (4672/4673)."),
  x("winlog.event_data.MemberName", "Group Member Name", "system", "string", "Distinguished name of the member added to or removed from a group (4728/4732)."),
  x("winlog.event_data.MemberSid", "Group Member SID", "system", "string", "SID of the member added to or removed from a group (4728/4732)."),

  // ── AI / LLM telemetry (OTel GenAI + MCP conventions) ──────────────────────
  // ExSIEM ships AI/MCP detection rules; these are the fields those log
  // sources (LLM gateways, agent frameworks, MCP servers) actually emit.
  x("gen_ai.system", "GenAI System", "ai", "string", "The model provider or inference system.", { sampleValues: ["anthropic", "openai", "ollama"] }),
  x("gen_ai.operation.name", "GenAI Operation", "ai", "string", "The operation performed against the model.", { sampleValues: ["chat", "embeddings", "tool_use"] }),
  x("gen_ai.request.model", "GenAI Requested Model", "ai", "string", "Model name the client requested."),
  x("gen_ai.request.max_tokens", "GenAI Max Tokens", "ai", "integer", "Maximum output tokens requested."),
  x("gen_ai.request.temperature", "GenAI Temperature", "ai", "float", "Sampling temperature of the request."),
  x("gen_ai.response.model", "GenAI Responding Model", "ai", "string", "Model that actually served the response."),
  x("gen_ai.response.id", "GenAI Response ID", "ai", "string", "Provider-assigned identifier of the response."),
  x("gen_ai.response.finish_reasons", "GenAI Finish Reasons", "ai", "array", "Why generation stopped.", { sampleValues: [["stop"], ["max_tokens"]] }),
  x("gen_ai.usage.input_tokens", "GenAI Input Tokens", "ai", "integer", "Tokens consumed by the prompt."),
  x("gen_ai.usage.output_tokens", "GenAI Output Tokens", "ai", "integer", "Tokens produced in the completion."),
  x("gen_ai.prompt", "GenAI Prompt", "ai", "string", "Prompt content sent to the model (when capture is enabled)."),
  x("gen_ai.completion", "GenAI Completion", "ai", "string", "Completion content returned by the model (when capture is enabled)."),
  x("gen_ai.agent.id", "GenAI Agent ID", "ai", "string", "Identifier of the AI agent that made the call."),
  x("gen_ai.agent.name", "GenAI Agent Name", "ai", "string", "Name of the AI agent that made the call."),
  x("gen_ai.tool.name", "GenAI Tool Name", "ai", "string", "Tool the model invoked during the operation."),
  x("gen_ai.tool.call.id", "GenAI Tool Call ID", "ai", "string", "Identifier of the tool invocation."),
  x("mcp.method.name", "MCP Method", "ai", "string", "JSON-RPC method of the MCP request.", { sampleValues: ["tools/call", "resources/read"] }),
  x("mcp.tool.name", "MCP Tool Name", "ai", "string", "Tool invoked over the Model Context Protocol."),
  x("mcp.session.id", "MCP Session ID", "ai", "string", "Session identifier of the MCP connection."),
  x("mcp.resource.uri", "MCP Resource URI", "ai", "string", "Resource URI accessed over the Model Context Protocol."),

  // ── Sysmon EventData (wave 3 — v85 field-coverage assessment, Windows depth) ──
  x("winlog.event_data.RuleName", "Sysmon Rule Name", "system", "string", "Sysmon configuration rule that matched the event."),
  x("winlog.event_data.Image", "Sysmon Image", "process", "string", "Full path of the process the Sysmon event describes.", { cimFieldName: "process_path" }),
  x("winlog.event_data.ParentImage", "Sysmon Parent Image", "process", "string", "Full path of the parent process (Sysmon 1).", { cimFieldName: "parent_process_path" }),
  x("winlog.event_data.ParentCommandLine", "Sysmon Parent Command Line", "process", "string", "Command line of the parent process (Sysmon 1)."),
  x("winlog.event_data.OriginalFileName", "Sysmon Original File Name", "process", "string", "OriginalFileName from the image's version resource — survives renaming (Sysmon 1)."),
  x("winlog.event_data.IntegrityLevel", "Process Integrity Level", "process", "string", "Windows integrity level of the process.", { sampleValues: ["Low", "Medium", "High", "System"] }),
  x("winlog.event_data.LogonGuid", "Sysmon Logon GUID", "authentication", "string", "GUID of the logon session the process belongs to."),
  x("winlog.event_data.Hashes", "Sysmon Hashes", "process", "string", "Hash string of the image as configured in Sysmon.", { sampleValues: ["SHA256=...,IMPHASH=..."] }),
  x("winlog.event_data.SourceImage", "Sysmon Source Image", "process", "string", "Process that initiated the access or injection (Sysmon 8/10)."),
  x("winlog.event_data.TargetImage", "Sysmon Target Image", "process", "string", "Process that was accessed or injected into (Sysmon 8/10) — lsass.exe here is the credential-dump tell."),
  x("winlog.event_data.GrantedAccess", "Sysmon Granted Access", "process", "string", "Access mask granted on process access (Sysmon 10).", { sampleValues: ["0x1010", "0x1fffff"] }),
  x("winlog.event_data.CallTrace", "Sysmon Call Trace", "process", "string", "Stack trace of the process-access call (Sysmon 10)."),
  x("winlog.event_data.StartAddress", "Sysmon Thread Start Address", "process", "string", "Start address of the remotely created thread (Sysmon 8)."),
  x("winlog.event_data.ImageLoaded", "Sysmon Image Loaded", "process", "string", "Path of the loaded module (Sysmon 7).", { cimFieldName: "loaded_file_path" }),
  x("winlog.event_data.Signed", "Sysmon Signed", "process", "string", "Whether the loaded module is signed (Sysmon 7).", { sampleValues: ["true", "false"] }),
  x("winlog.event_data.Signature", "Sysmon Signature", "process", "string", "Signer name of the loaded module (Sysmon 7)."),
  x("winlog.event_data.SignatureStatus", "Sysmon Signature Status", "process", "string", "Signature validity of the loaded module (Sysmon 7).", { sampleValues: ["Valid", "Expired"] }),
  x("winlog.event_data.TargetFilename", "Sysmon Target Filename", "file", "string", "File that was created or timestomped (Sysmon 2/11).", { cimFieldName: "file_path" }),
  x("winlog.event_data.TargetObject", "Sysmon Registry Target", "registry", "string", "Full registry path that was created or modified (Sysmon 12/13).", { cimFieldName: "registry_path" }),
  x("winlog.event_data.Details", "Sysmon Registry Details", "registry", "string", "Value data written to the registry (Sysmon 13)."),
  x("winlog.event_data.PipeName", "Sysmon Pipe Name", "system", "string", "Named pipe that was created or connected (Sysmon 17/18) — well-known C2 frameworks use recognizable pipe names."),
  x("winlog.event_data.QueryName", "Sysmon DNS Query", "dns", "string", "Domain name the process resolved (Sysmon 22).", { cimFieldName: "query" }),
  x("winlog.event_data.QueryResults", "Sysmon DNS Results", "dns", "string", "Resolution results of the DNS query (Sysmon 22)."),
  x("winlog.event_data.SourceIp", "Sysmon Source IP", "network", "string", "Source IP of the network connection (Sysmon 3)."),
  x("winlog.event_data.SourcePort", "Sysmon Source Port", "network", "string", "Source port of the network connection (Sysmon 3)."),
  x("winlog.event_data.DestinationIp", "Sysmon Destination IP", "network", "string", "Destination IP of the network connection (Sysmon 3)."),
  x("winlog.event_data.DestinationPort", "Sysmon Destination Port", "network", "string", "Destination port of the network connection (Sysmon 3)."),
  x("winlog.event_data.DestinationHostname", "Sysmon Destination Hostname", "network", "string", "Destination hostname of the network connection (Sysmon 3)."),
  x("winlog.event_data.Initiated", "Sysmon Connection Initiated", "network", "string", "Whether the host initiated the connection (Sysmon 3).", { sampleValues: ["true", "false"] }),
  x("winlog.event_data.CurrentDirectory", "Sysmon Current Directory", "process", "string", "Working directory of the created process (Sysmon 1)."),

  // ── Email authentication results (wave 3 — no ECS equivalent exists) ───────
  x("email.spf.result", "SPF Result", "email", "string", "SPF evaluation result for the message.", { sampleValues: ["pass", "fail", "softfail", "none"] }),
  x("email.dkim.result", "DKIM Result", "email", "string", "DKIM signature verification result for the message.", { sampleValues: ["pass", "fail", "none"] }),
  x("email.dmarc.result", "DMARC Result", "email", "string", "DMARC policy evaluation result for the message.", { sampleValues: ["pass", "fail", "bestguesspass"] }),
  x("email.authentication_results", "Authentication-Results Header", "email", "string", "Raw Authentication-Results header of the message."),

  // ── API routing (wave 3 — OTel HTTP semconv) ───────────────────────────────
  x("http.route", "HTTP Route", "http", "string", "Matched route template of the request (OTel convention).", { sampleValues: ["/api/users/:id"] }),

  // ── Zeek / Corelight (wave 4 — vendor extraction sets) ─────────────────────
  x("zeek.session_id", "Zeek UID", "network", "string", "Zeek connection UID linking log entries across zeek.* logs."),
  x("zeek.conn.duration", "Zeek Connection Duration", "network", "float", "Duration of the connection in seconds."),
  x("zeek.conn.orig_bytes", "Zeek Originator Bytes", "network", "integer", "Payload bytes the originator sent."),
  x("zeek.conn.resp_bytes", "Zeek Responder Bytes", "network", "integer", "Payload bytes the responder sent."),
  x("zeek.conn.state", "Zeek Connection State", "network", "string", "Zeek connection state code.", { sampleValues: ["SF", "S0", "REJ", "RSTO"] }),
  x("zeek.conn.history", "Zeek Connection History", "network", "string", "Per-packet state history string of the connection.", { sampleValues: ["ShADadFf"] }),
  x("zeek.conn.local_orig", "Zeek Local Originator", "network", "boolean", "Whether the connection originated locally."),
  x("zeek.conn.local_resp", "Zeek Local Responder", "network", "boolean", "Whether the connection responded locally."),
  x("zeek.conn.missed_bytes", "Zeek Missed Bytes", "network", "integer", "Bytes missed in content gaps (packet loss)."),
  x("zeek.dns.query", "Zeek DNS Query", "dns", "string", "Domain name queried.", { cimFieldName: "query" }),
  x("zeek.dns.qtype_name", "Zeek DNS Query Type", "dns", "string", "Query type name.", { sampleValues: ["A", "TXT", "NULL"] }),
  x("zeek.dns.rcode_name", "Zeek DNS Response Code", "dns", "string", "Response code name.", { sampleValues: ["NOERROR", "NXDOMAIN"] }),
  x("zeek.dns.answers", "Zeek DNS Answers", "dns", "array", "Answers returned for the query."),
  x("zeek.dns.TTLs", "Zeek DNS TTLs", "dns", "array", "TTLs of the returned answers."),
  x("zeek.dns.rejected", "Zeek DNS Rejected", "dns", "boolean", "Whether the query was rejected by the server."),
  x("zeek.http.method", "Zeek HTTP Method", "http", "string", "HTTP request method."),
  x("zeek.http.host", "Zeek HTTP Host", "http", "string", "Host header of the request."),
  x("zeek.http.uri", "Zeek HTTP URI", "http", "string", "Requested URI."),
  x("zeek.http.referrer", "Zeek HTTP Referrer", "http", "string", "Referrer header of the request."),
  x("zeek.http.user_agent", "Zeek HTTP User Agent", "http", "string", "User agent of the request."),
  x("zeek.http.status_code", "Zeek HTTP Status", "http", "integer", "Response status code."),
  x("zeek.http.resp_mime_types", "Zeek Response MIME Types", "http", "array", "MIME types of the response body."),
  x("zeek.ssl.version", "Zeek SSL Version", "tls", "string", "SSL/TLS version negotiated."),
  x("zeek.ssl.cipher", "Zeek SSL Cipher", "tls", "string", "Cipher suite negotiated."),
  x("zeek.ssl.server_name", "Zeek SSL SNI", "tls", "string", "Server name indication of the session."),
  x("zeek.ssl.established", "Zeek SSL Established", "tls", "boolean", "Whether the TLS handshake completed."),
  x("zeek.ssl.validation_status", "Zeek Certificate Validation", "tls", "string", "Certificate chain validation result.", { sampleValues: ["ok", "self signed certificate"] }),
  x("zeek.ssl.ja3", "Zeek JA3", "tls", "string", "JA3 fingerprint of the client hello."),
  x("zeek.ssl.ja3s", "Zeek JA3S", "tls", "string", "JA3S fingerprint of the server hello."),
  x("zeek.files.mime_type", "Zeek File MIME Type", "file", "string", "MIME type of the transferred file."),
  x("zeek.files.filename", "Zeek File Name", "file", "string", "Name of the transferred file."),
  x("zeek.files.total_bytes", "Zeek File Size", "file", "integer", "Total bytes of the transferred file."),
  x("zeek.files.sha256", "Zeek File SHA256", "file", "string", "SHA-256 of the transferred file."),
  x("zeek.files.source", "Zeek File Source", "file", "string", "Protocol the file was carried over.", { sampleValues: ["HTTP", "SMTP", "SSL"] }),
  x("zeek.notice.note", "Zeek Notice Type", "threat", "string", "Type of the Zeek notice.", { sampleValues: ["Scan::Port_Scan", "SSL::Invalid_Server_Cert"] }),
  x("zeek.notice.msg", "Zeek Notice Message", "threat", "string", "Human-readable message of the notice."),
  x("zeek.notice.sub", "Zeek Notice Sub-message", "threat", "string", "Sub-message with additional notice detail."),

  // ── Suricata EVE (wave 4) ──────────────────────────────────────────────────
  x("suricata.eve.event_type", "Suricata Event Type", "network", "string", "EVE record type.", { sampleValues: ["alert", "dns", "http", "tls", "flow"] }),
  x("suricata.eve.flow_id", "Suricata Flow ID", "network", "string", "Flow identifier linking EVE records."),
  x("suricata.eve.in_iface", "Suricata Interface", "network", "string", "Capture interface the packet arrived on."),
  x("suricata.eve.alert.signature", "Suricata Signature", "threat", "string", "Alert rule message text.", { cimFieldName: "signature" }),
  x("suricata.eve.alert.signature_id", "Suricata Signature ID", "threat", "integer", "Alert rule identifier (SID).", { cimFieldName: "signature_id" }),
  x("suricata.eve.alert.category", "Suricata Category", "threat", "string", "Classification of the alert.", { sampleValues: ["A Network Trojan was detected"] }),
  x("suricata.eve.alert.severity", "Suricata Severity", "threat", "integer", "Numeric severity of the alert (1 = highest)."),
  x("suricata.eve.alert.action", "Suricata Action", "threat", "string", "What the engine did with the packet.", { sampleValues: ["allowed", "blocked"] }),
  x("suricata.eve.app_proto", "Suricata App Protocol", "network", "string", "Application protocol detected on the flow."),
  x("suricata.eve.payload_printable", "Suricata Payload", "network", "string", "Printable payload excerpt of the triggering packet."),

  // ── NetFlow / IPFIX (wave 4) ───────────────────────────────────────────────
  x("netflow.exporter.address", "NetFlow Exporter", "network", "string", "Address of the device that exported the flow record."),
  x("netflow.flow_start_milliseconds", "Flow Start", "network", "datetime", "Start time of the flow."),
  x("netflow.flow_end_milliseconds", "Flow End", "network", "datetime", "End time of the flow."),
  x("netflow.octet_delta_count", "Flow Octets", "network", "integer", "Octets in the flow since the last report."),
  x("netflow.packet_delta_count", "Flow Packets", "network", "integer", "Packets in the flow since the last report."),
  x("netflow.tcp_control_bits", "Flow TCP Flags", "network", "integer", "Cumulative TCP flags observed on the flow."),
  x("netflow.ingress_interface", "Flow Ingress Interface", "network", "integer", "SNMP index of the ingress interface."),
  x("netflow.egress_interface", "Flow Egress Interface", "network", "integer", "SNMP index of the egress interface."),
  x("netflow.ip_class_of_service", "Flow ToS/DSCP", "network", "integer", "IP class of service of the flow."),

  // ── Okta System Log (wave 4) ───────────────────────────────────────────────
  x("okta.event_type", "Okta Event Type", "authentication", "string", "Okta event type identifier.", { sampleValues: ["user.session.start", "user.account.lock"] }),
  x("okta.outcome.result", "Okta Outcome", "authentication", "string", "Result of the Okta event.", { sampleValues: ["SUCCESS", "FAILURE", "CHALLENGE"] }),
  x("okta.outcome.reason", "Okta Outcome Reason", "authentication", "string", "Reason accompanying the outcome.", { sampleValues: ["INVALID_CREDENTIALS"] }),
  x("okta.actor.id", "Okta Actor ID", "authentication", "string", "Identifier of the actor that performed the action."),
  x("okta.actor.type", "Okta Actor Type", "authentication", "string", "Type of the actor.", { sampleValues: ["User", "SystemPrincipal"] }),
  x("okta.actor.alternate_id", "Okta Actor Login", "authentication", "string", "Login/email of the actor."),
  x("okta.actor.display_name", "Okta Actor Display Name", "authentication", "string", "Display name of the actor."),
  x("okta.client.ip", "Okta Client IP", "authentication", "string", "IP address the request came from."),
  x("okta.client.user_agent.raw_user_agent", "Okta Client User Agent", "authentication", "string", "User agent of the client request."),
  x("okta.client.zone", "Okta Network Zone", "authentication", "string", "Okta network zone the request matched."),
  x("okta.authentication_context.authentication_provider", "Okta Auth Provider", "authentication", "string", "Provider that handled the authentication.", { sampleValues: ["OKTA_AUTHENTICATION_PROVIDER", "ACTIVE_DIRECTORY"] }),
  x("okta.authentication_context.credential_type", "Okta Credential Type", "authentication", "string", "Credential type used.", { sampleValues: ["PASSWORD", "OTP"] }),
  x("okta.authentication_context.external_session_id", "Okta Session ID", "authentication", "string", "External session identifier of the authentication."),
  x("okta.debug_context.debug_data.risk_level", "Okta Risk Level", "authentication", "string", "Risk level Okta assigned to the sign-in.", { sampleValues: ["LOW", "MEDIUM", "HIGH"] }),
  x("okta.debug_context.debug_data.risk_behaviors", "Okta Risk Behaviors", "authentication", "string", "Risk behaviors detected on the sign-in.", { sampleValues: ["New Device", "New Geo-Location"] }),
  x("okta.security_context.is_proxy", "Okta Proxy Flag", "authentication", "boolean", "Whether the client IP is a known proxy/anonymizer."),

  // ── AWS CloudTrail (wave 4) ────────────────────────────────────────────────
  x("aws.cloudtrail.event_version", "CloudTrail Event Version", "cloud", "string", "CloudTrail record format version."),
  x("aws.cloudtrail.user_identity.type", "CloudTrail Identity Type", "cloud", "string", "Type of the identity that made the call.", { sampleValues: ["IAMUser", "AssumedRole", "Root"] }),
  x("aws.cloudtrail.user_identity.arn", "CloudTrail Identity ARN", "cloud", "string", "ARN of the identity that made the call."),
  x("aws.cloudtrail.user_identity.access_key_id", "CloudTrail Access Key ID", "cloud", "string", "Access key the call was signed with."),
  x("aws.cloudtrail.user_identity.session_context.session_issuer.arn", "CloudTrail Session Issuer", "cloud", "string", "Role ARN that issued the temporary session."),
  x("aws.cloudtrail.user_identity.session_context.attributes.mfa_authenticated", "CloudTrail MFA Authenticated", "cloud", "string", "Whether the session authenticated with MFA.", { sampleValues: ["true", "false"] }),
  x("aws.cloudtrail.error_code", "CloudTrail Error Code", "cloud", "string", "AWS error code the call returned.", { sampleValues: ["AccessDenied", "UnauthorizedOperation"] }),
  x("aws.cloudtrail.error_message", "CloudTrail Error Message", "cloud", "string", "AWS error message the call returned."),
  x("aws.cloudtrail.request_parameters", "CloudTrail Request Parameters", "cloud", "string", "Request parameters of the API call (stringified)."),
  x("aws.cloudtrail.response_elements", "CloudTrail Response Elements", "cloud", "string", "Response elements of the API call (stringified)."),
  x("aws.cloudtrail.read_only", "CloudTrail Read Only", "cloud", "boolean", "Whether the operation was read-only."),
  x("aws.cloudtrail.management_event", "CloudTrail Management Event", "cloud", "boolean", "Whether the record is a management-plane event."),
  x("aws.cloudtrail.recipient_account_id", "CloudTrail Recipient Account", "cloud", "string", "Account that received the event."),
  x("aws.cloudtrail.vpc_endpoint_id", "CloudTrail VPC Endpoint", "cloud", "string", "VPC endpoint the call traversed, if any."),

  // ── Azure sign-in / activity logs (wave 4) ─────────────────────────────────
  x("azure.tenant_id", "Azure Tenant ID", "cloud", "string", "Azure AD tenant of the event."),
  x("azure.correlation_id", "Azure Correlation ID", "cloud", "string", "Correlation identifier linking related Azure records."),
  x("azure.signinlogs.properties.app_display_name", "Azure App Name", "cloud", "string", "Application the sign-in targeted."),
  x("azure.signinlogs.properties.client_app_used", "Azure Client App", "cloud", "string", "Client application used for the sign-in — legacy protocols here bypass MFA.", { sampleValues: ["Browser", "Exchange ActiveSync", "IMAP4"] }),
  x("azure.signinlogs.properties.conditional_access_status", "Azure CA Status", "cloud", "string", "Conditional access evaluation result.", { sampleValues: ["success", "failure", "notApplied"] }),
  x("azure.signinlogs.properties.risk_state", "Azure Risk State", "cloud", "string", "Identity-protection risk state of the sign-in.", { sampleValues: ["none", "atRisk", "confirmedCompromised"] }),
  x("azure.signinlogs.properties.risk_level_aggregated", "Azure Aggregated Risk", "cloud", "string", "Aggregated risk level of the user.", { sampleValues: ["low", "medium", "high"] }),
  x("azure.signinlogs.properties.risk_level_during_signin", "Azure Sign-in Risk", "cloud", "string", "Risk level evaluated during the sign-in."),
  x("azure.signinlogs.properties.device_detail.operating_system", "Azure Device OS", "cloud", "string", "Operating system of the signing-in device."),
  x("azure.signinlogs.properties.device_detail.is_compliant", "Azure Device Compliant", "cloud", "boolean", "Whether the device is marked compliant in Intune."),
  x("azure.signinlogs.properties.device_detail.is_managed", "Azure Device Managed", "cloud", "boolean", "Whether the device is managed."),
  x("azure.signinlogs.properties.status.error_code", "Azure Sign-in Error Code", "cloud", "integer", "AAD error code of a failed sign-in.", { sampleValues: [50126, 50053] }),
  x("azure.activitylogs.operation_name", "Azure Operation Name", "cloud", "string", "Resource operation performed.", { sampleValues: ["Microsoft.Compute/virtualMachines/write"] }),
  x("azure.activitylogs.result_type", "Azure Result Type", "cloud", "string", "Result of the operation.", { sampleValues: ["Success", "Failure"] }),
  x("azure.resource.group", "Azure Resource Group", "cloud", "string", "Resource group the operation targeted."),

  // ── GCP audit logs (wave 4) ────────────────────────────────────────────────
  x("gcp.audit.service_name", "GCP Service Name", "cloud", "string", "GCP service the call targeted.", { sampleValues: ["iam.googleapis.com", "storage.googleapis.com"] }),
  x("gcp.audit.method_name", "GCP Method Name", "cloud", "string", "API method that was called.", { sampleValues: ["google.iam.admin.v1.CreateServiceAccountKey"] }),
  x("gcp.audit.resource_name", "GCP Resource Name", "cloud", "string", "Full resource name the call targeted."),
  x("gcp.audit.authentication_info.principal_email", "GCP Principal", "cloud", "string", "Identity that made the call."),
  x("gcp.audit.authorization_info.granted", "GCP Authorization Granted", "cloud", "boolean", "Whether the authorization check passed."),
  x("gcp.audit.authorization_info.permission", "GCP Permission", "cloud", "string", "IAM permission that was checked."),
  x("gcp.audit.request_metadata.caller_ip", "GCP Caller IP", "cloud", "string", "IP address the call came from."),
  x("gcp.audit.status.message", "GCP Status Message", "cloud", "string", "Status message of the call result."),

  // ── Office 365 / Microsoft 365 audit (wave 4) ──────────────────────────────
  x("o365.audit.Workload", "O365 Workload", "cloud", "string", "Microsoft 365 workload the event came from.", { sampleValues: ["Exchange", "SharePoint", "AzureActiveDirectory"] }),
  x("o365.audit.Operation", "O365 Operation", "cloud", "string", "Operation performed.", { sampleValues: ["FileDownloaded", "New-InboxRule", "Add-MailboxPermission"] }),
  x("o365.audit.ResultStatus", "O365 Result", "cloud", "string", "Result of the operation.", { sampleValues: ["Succeeded", "Failed"] }),
  x("o365.audit.UserId", "O365 User", "cloud", "string", "User principal that performed the operation."),
  x("o365.audit.ClientIP", "O365 Client IP", "cloud", "string", "Client IP the operation came from."),
  x("o365.audit.ObjectId", "O365 Object", "cloud", "string", "Object the operation targeted (file, mailbox, policy)."),
  x("o365.audit.LogonType", "O365 Logon Type", "cloud", "string", "Mailbox logon type — Admin/Delegate access to another mailbox is the BEC review point.", { sampleValues: ["Owner", "Admin", "Delegate"] }),
  x("o365.audit.Parameters", "O365 Parameters", "cloud", "string", "Operation parameters (stringified) — inbox-rule forwarding targets live here."),
  x("o365.audit.MailboxOwnerUPN", "O365 Mailbox Owner", "cloud", "string", "Owner of the mailbox the operation touched."),
  x("o365.audit.SiteUrl", "O365 Site URL", "cloud", "string", "SharePoint/OneDrive site of the operation."),
  x("o365.audit.SourceFileName", "O365 File Name", "cloud", "string", "File the operation targeted."),

  // ── Kubernetes audit log (wave 4) ──────────────────────────────────────────
  x("kubernetes.audit.verb", "K8s Audit Verb", "orchestrator", "string", "Request verb of the API call.", { sampleValues: ["get", "create", "delete", "exec"] }),
  x("kubernetes.audit.stage", "K8s Audit Stage", "orchestrator", "string", "Stage of the request when the record was generated.", { sampleValues: ["ResponseComplete"] }),
  x("kubernetes.audit.user.username", "K8s Audit User", "orchestrator", "string", "User that made the API call."),
  x("kubernetes.audit.user.groups", "K8s Audit Groups", "orchestrator", "array", "Groups of the calling user."),
  x("kubernetes.audit.impersonated_user.username", "K8s Impersonated User", "orchestrator", "string", "User being impersonated, if impersonation was used."),
  x("kubernetes.audit.source_ips", "K8s Source IPs", "orchestrator", "array", "Source IPs of the API call."),
  x("kubernetes.audit.object_ref.resource", "K8s Resource", "orchestrator", "string", "Resource type the call targeted.", { sampleValues: ["pods", "secrets", "clusterrolebindings"] }),
  x("kubernetes.audit.object_ref.namespace", "K8s Namespace", "orchestrator", "string", "Namespace the call targeted."),
  x("kubernetes.audit.object_ref.name", "K8s Object Name", "orchestrator", "string", "Name of the object the call targeted."),
  x("kubernetes.audit.object_ref.subresource", "K8s Subresource", "orchestrator", "string", "Subresource of the call — exec/attach/portforward are the interactive-access tells.", { sampleValues: ["exec", "log", "status"] }),
  x("kubernetes.audit.response_status.code", "K8s Response Code", "orchestrator", "integer", "HTTP status code of the API response."),
  x("kubernetes.audit.annotations.authorization_decision", "K8s Authz Decision", "orchestrator", "string", "Authorization decision on the request.", { sampleValues: ["allow", "forbid"] }),

  // ── CrowdStrike Falcon (wave 4) ────────────────────────────────────────────
  x("crowdstrike.event.DetectName", "Falcon Detect Name", "threat", "string", "Name of the Falcon detection."),
  x("crowdstrike.event.DetectDescription", "Falcon Detect Description", "threat", "string", "Description of the Falcon detection."),
  x("crowdstrike.event.Severity", "Falcon Severity", "threat", "integer", "Numeric severity of the detection."),
  x("crowdstrike.event.SeverityName", "Falcon Severity Name", "threat", "string", "Severity label of the detection.", { sampleValues: ["Critical", "High", "Medium"] }),
  x("crowdstrike.event.Tactic", "Falcon Tactic", "threat", "string", "ATT&CK tactic of the detection."),
  x("crowdstrike.event.Technique", "Falcon Technique", "threat", "string", "ATT&CK technique of the detection."),
  x("crowdstrike.event.PatternDispositionDescription", "Falcon Disposition", "threat", "string", "What Falcon did about the behavior.", { sampleValues: ["Prevention, process killed."] }),
  x("crowdstrike.event.ComputerName", "Falcon Computer Name", "host", "string", "Host the detection fired on."),
  x("crowdstrike.event.UserName", "Falcon User Name", "user", "string", "User associated with the detection."),
  x("crowdstrike.event.FileName", "Falcon File Name", "file", "string", "File involved in the detection."),
  x("crowdstrike.event.FilePath", "Falcon File Path", "file", "string", "Path of the file involved in the detection."),
  x("crowdstrike.event.CommandLine", "Falcon Command Line", "process", "string", "Command line of the detected process."),
  x("crowdstrike.event.SHA256String", "Falcon SHA256", "file", "string", "SHA-256 of the file involved in the detection."),
  x("crowdstrike.event.MD5String", "Falcon MD5", "file", "string", "MD5 of the file involved in the detection."),
  x("crowdstrike.event.ParentImageFileName", "Falcon Parent Image", "process", "string", "Parent process image of the detection."),
  x("crowdstrike.event.GrandparentImageFileName", "Falcon Grandparent Image", "process", "string", "Grandparent process image of the detection."),

  // ── Storage volumes (ECS volume.*, wave 4) ─────────────────────────────────
  e("volume.bus_type", "Volume Bus Type", "device", "string", "Bus type of the attached device.", { sampleValues: ["USB", "SATA"] }),
  e("volume.device_name", "Volume Device Name", "device", "string", "Device name of the volume."),
  e("volume.file_system_type", "Volume File System", "device", "string", "File system of the volume.", { sampleValues: ["NTFS", "exFAT"] }),
  e("volume.mount_name", "Volume Mount Name", "device", "string", "Mount point or drive letter of the volume."),
  e("volume.nt_name", "Volume NT Name", "device", "string", "Windows NT device name of the volume."),
  e("volume.product_id", "Volume Product ID", "device", "string", "Product identifier of the device."),
  e("volume.product_name", "Volume Product Name", "device", "string", "Product name of the device."),
  e("volume.removable", "Volume Removable", "device", "boolean", "Whether the volume is removable media — the USB exfiltration pivot."),
  e("volume.serial_number", "Volume Serial Number", "device", "string", "Serial number of the device."),
  e("volume.size", "Volume Size", "device", "integer", "Size of the volume in bytes."),
  e("volume.vendor_id", "Volume Vendor ID", "device", "string", "Vendor identifier of the device."),
  e("volume.vendor_name", "Volume Vendor Name", "device", "string", "Vendor name of the device."),
  e("volume.writable", "Volume Writable", "device", "boolean", "Whether the volume is writable."),

  // ── ECS long-tail additions (wave 4) ───────────────────────────────────────
  e("process.previous.args", "Previous Process Arguments", "process", "array", "Arguments of the previous image before exec replaced it."),
  e("process.previous.executable", "Previous Process Executable", "process", "string", "Executable of the previous image before exec replaced it."),
  e("process.supplemental_groups.id", "Supplemental Group IDs", "process", "array", "IDs of the process's supplemental groups."),
  e("process.supplemental_groups.name", "Supplemental Group Names", "process", "array", "Names of the process's supplemental groups."),

  // ── Palo Alto PAN-OS (wave 5 — firewall vendor sets) ───────────────────────
  x("panw.panos.type", "PAN-OS Log Type", "network", "string", "PAN-OS log type.", { sampleValues: ["TRAFFIC", "THREAT", "SYSTEM"] }),
  x("panw.panos.sub_type", "PAN-OS Log Subtype", "network", "string", "PAN-OS log subtype.", { sampleValues: ["vulnerability", "url", "wildfire"] }),
  x("panw.panos.action", "PAN-OS Action", "network", "string", "Action the firewall took on the session.", { cimFieldName: "action", sampleValues: ["allow", "deny", "drop", "reset-both"] }),
  x("panw.panos.ruleset", "PAN-OS Rule", "network", "string", "Security rule that matched the session.", { cimFieldName: "rule" }),
  x("panw.panos.source.zone", "PAN-OS Source Zone", "network", "string", "Zone the session entered from.", { cimFieldName: "src_zone" }),
  x("panw.panos.destination.zone", "PAN-OS Destination Zone", "network", "string", "Zone the session left toward.", { cimFieldName: "dest_zone" }),
  x("panw.panos.source.interface", "PAN-OS Source Interface", "network", "string", "Ingress interface of the session."),
  x("panw.panos.destination.interface", "PAN-OS Destination Interface", "network", "string", "Egress interface of the session."),
  x("panw.panos.source.nat.ip", "PAN-OS Source NAT IP", "network", "string", "Post-NAT source address of the session."),
  x("panw.panos.destination.nat.ip", "PAN-OS Destination NAT IP", "network", "string", "Post-NAT destination address of the session."),
  x("panw.panos.threat.name", "PAN-OS Threat Name", "threat", "string", "Name of the detected threat or signature."),
  x("panw.panos.threat.id", "PAN-OS Threat ID", "threat", "string", "Identifier of the detected threat."),
  x("panw.panos.url.category", "PAN-OS URL Category", "http", "string", "URL-filtering category of the request.", { sampleValues: ["malware", "proxy-avoidance-and-anonymizers"] }),
  x("panw.panos.session_id", "PAN-OS Session ID", "network", "string", "Firewall session identifier."),

  // ── Fortinet FortiGate (wave 5) ────────────────────────────────────────────
  x("fortinet.firewall.type", "FortiGate Log Type", "network", "string", "FortiGate log type.", { sampleValues: ["traffic", "utm", "event"] }),
  x("fortinet.firewall.subtype", "FortiGate Log Subtype", "network", "string", "FortiGate log subtype.", { sampleValues: ["forward", "ips", "virus", "webfilter"] }),
  x("fortinet.firewall.action", "FortiGate Action", "network", "string", "Action taken on the session.", { cimFieldName: "action", sampleValues: ["accept", "deny", "blocked"] }),
  x("fortinet.firewall.policyid", "FortiGate Policy ID", "network", "string", "Firewall policy that matched.", { cimFieldName: "rule" }),
  x("fortinet.firewall.policyname", "FortiGate Policy Name", "network", "string", "Name of the matching firewall policy."),
  x("fortinet.firewall.srcintf", "FortiGate Source Interface", "network", "string", "Ingress interface of the session."),
  x("fortinet.firewall.dstintf", "FortiGate Destination Interface", "network", "string", "Egress interface of the session."),
  x("fortinet.firewall.vd", "FortiGate VDOM", "network", "string", "Virtual domain of the session."),
  x("fortinet.firewall.sessionid", "FortiGate Session ID", "network", "string", "Firewall session identifier."),
  x("fortinet.firewall.app", "FortiGate Application", "network", "string", "Application detected on the session."),
  x("fortinet.firewall.appcat", "FortiGate App Category", "network", "string", "Application-control category of the session."),
  x("fortinet.firewall.attack", "FortiGate Attack Name", "threat", "string", "IPS attack signature that fired.", { cimFieldName: "signature" }),
  x("fortinet.firewall.attackid", "FortiGate Attack ID", "threat", "string", "Identifier of the IPS signature.", { cimFieldName: "signature_id" }),
  x("fortinet.firewall.crscore", "FortiGate Risk Score", "threat", "integer", "Client reputation risk score of the event."),
  x("fortinet.firewall.crlevel", "FortiGate Risk Level", "threat", "string", "Client reputation risk level of the event."),
  x("fortinet.firewall.msg", "FortiGate Message", "network", "string", "Log message text."),

  // ── Cisco ASA / Firepower (wave 5) ─────────────────────────────────────────
  x("cisco.asa.message_id", "ASA Message ID", "network", "string", "ASA syslog message identifier.", { sampleValues: ["106023", "302013", "113005"] }),
  x("cisco.asa.connection_id", "ASA Connection ID", "network", "string", "Connection identifier on the firewall."),
  x("cisco.asa.source_interface", "ASA Source Interface", "network", "string", "Interface the traffic arrived on.", { cimFieldName: "src_interface" }),
  x("cisco.asa.destination_interface", "ASA Destination Interface", "network", "string", "Interface the traffic left on.", { cimFieldName: "dest_interface" }),
  x("cisco.asa.rule_name", "ASA Rule Name", "network", "string", "Access-list or rule that matched.", { cimFieldName: "rule" }),
  x("cisco.asa.threat_level", "ASA Threat Level", "threat", "string", "Threat level of botnet-filter events."),
  x("cisco.asa.threat_category", "ASA Threat Category", "threat", "string", "Threat category of botnet-filter events."),
  x("cisco.asa.username", "ASA Username", "authentication", "string", "User associated with the event (VPN/AAA)."),
  x("cisco.asa.destination_username", "ASA Destination User", "authentication", "string", "Destination user of the event."),
  x("cisco.asa.mapped_source_ip", "ASA Mapped Source IP", "network", "string", "NAT-mapped source address."),
  x("cisco.asa.mapped_destination_ip", "ASA Mapped Destination IP", "network", "string", "NAT-mapped destination address."),

  // ── Linux auditd (wave 5) ──────────────────────────────────────────────────
  x("auditd.log.record_type", "Auditd Record Type", "system", "string", "Type of the audit record.", { sampleValues: ["SYSCALL", "EXECVE", "USER_LOGIN"] }),
  x("auditd.log.sequence", "Auditd Sequence", "system", "integer", "Sequence number of the audit event."),
  x("auditd.log.syscall", "Auditd Syscall", "system", "string", "System call that generated the record.", { sampleValues: ["execve", "openat", "connect"] }),
  x("auditd.log.exit", "Auditd Exit Code", "system", "string", "Return value of the system call."),
  x("auditd.log.key", "Auditd Rule Key", "system", "string", "Key of the audit rule that matched — the label hunters filter on."),
  x("auditd.log.auid", "Auditd Audit UID", "authentication", "string", "Login UID that survives su/sudo — the original human behind the action."),
  x("auditd.log.uid", "Auditd UID", "authentication", "string", "UID the syscall executed as."),
  x("auditd.log.euid", "Auditd Effective UID", "authentication", "string", "Effective UID of the syscall — 0 with a non-zero auid is the escalation tell."),
  x("auditd.log.tty", "Auditd TTY", "system", "string", "Controlling terminal of the process."),
  x("auditd.log.exe", "Auditd Executable", "process", "string", "Executable that made the syscall."),
  x("auditd.log.a0", "Auditd Arg 0", "process", "string", "First argument of the system call."),
  x("auditd.summary.actor.primary", "Auditd Primary Actor", "authentication", "string", "Primary actor (audit UID) of the summarized event."),
  x("auditd.summary.actor.secondary", "Auditd Secondary Actor", "authentication", "string", "Secondary actor (acting UID) of the summarized event."),
  x("auditd.summary.object.type", "Auditd Object Type", "system", "string", "Type of the object acted on.", { sampleValues: ["file", "socket", "process"] }),
  x("auditd.summary.object.primary", "Auditd Object", "system", "string", "Primary identifier of the object acted on."),
  x("auditd.summary.how", "Auditd How", "system", "string", "Executable or mechanism used to act on the object."),

  // ── Google Workspace audit (wave 5) ────────────────────────────────────────
  x("google_workspace.event.type", "Workspace Event Type", "cloud", "string", "Category of the Workspace admin event.", { sampleValues: ["login", "drive", "admin"] }),
  x("google_workspace.event.name", "Workspace Event Name", "cloud", "string", "Specific Workspace event.", { sampleValues: ["login_success", "download", "CREATE_USER"] }),
  x("google_workspace.actor.email", "Workspace Actor", "cloud", "string", "Account that performed the action."),
  x("google_workspace.login.type", "Workspace Login Type", "authentication", "string", "Type of the login event.", { sampleValues: ["google_password", "saml"] }),
  x("google_workspace.login.challenge_method", "Workspace Challenge Method", "authentication", "string", "2SV challenge method used.", { sampleValues: ["totp", "security_key"] }),
  x("google_workspace.login.is_suspicious", "Workspace Suspicious Login", "authentication", "boolean", "Whether Google flagged the login as suspicious."),
  x("google_workspace.drive.file.type", "Workspace File Type", "cloud", "string", "Type of the Drive item.", { sampleValues: ["document", "spreadsheet", "folder"] }),
  x("google_workspace.drive.visibility", "Workspace Drive Visibility", "cloud", "string", "Visibility of the Drive item after the action — people_with_link on a sensitive doc is the exposure tell.", { sampleValues: ["private", "people_with_link", "public_on_the_web"] }),
  x("google_workspace.drive.owner", "Workspace Drive Owner", "cloud", "string", "Owner of the Drive item."),
  x("google_workspace.admin.setting.name", "Workspace Admin Setting", "cloud", "string", "Admin setting that was changed."),
  x("google_workspace.admin.new_value", "Workspace New Value", "cloud", "string", "New value of the changed setting."),
  x("google_workspace.admin.old_value", "Workspace Old Value", "cloud", "string", "Previous value of the changed setting."),
  x("google_workspace.admin.role.name", "Workspace Role Name", "cloud", "string", "Admin role involved in the event."),

  // ── GitHub audit log (wave 5) ──────────────────────────────────────────────
  x("github.category", "GitHub Category", "cloud", "string", "Category of the audit event.", { sampleValues: ["repo", "org", "team", "git"] }),
  x("github.org", "GitHub Organization", "cloud", "string", "Organization the event belongs to."),
  x("github.repo", "GitHub Repository", "cloud", "string", "Repository the event targeted."),
  x("github.actor_location.country_code", "GitHub Actor Country", "cloud", "string", "Country the acting user connected from."),
  x("github.user", "GitHub Target User", "cloud", "string", "User the action was performed on."),
  x("github.team", "GitHub Team", "cloud", "string", "Team the event targeted."),
  x("github.permission", "GitHub Permission", "cloud", "string", "Permission level granted or changed.", { sampleValues: ["read", "write", "admin"] }),
  x("github.visibility", "GitHub Visibility", "cloud", "string", "Repository visibility after the action — private-to-public is the exposure tell.", { sampleValues: ["private", "public", "internal"] }),
  x("github.oauth_application.name", "GitHub OAuth App", "cloud", "string", "OAuth application involved in the event."),
  x("github.programmatic_access_type", "GitHub Access Type", "cloud", "string", "Type of programmatic credential used.", { sampleValues: ["OAuth access token", "GitHub App server-to-server token"] }),

  // ── Microsoft Defender for Endpoint (wave 5) ───────────────────────────────
  x("microsoft.defender_endpoint.incidentId", "Defender Incident ID", "threat", "string", "Incident the alert belongs to."),
  x("microsoft.defender_endpoint.status", "Defender Alert Status", "threat", "string", "Status of the alert.", { sampleValues: ["New", "InProgress", "Resolved"] }),
  x("microsoft.defender_endpoint.classification", "Defender Classification", "threat", "string", "Analyst classification of the alert.", { sampleValues: ["TruePositive", "FalsePositive"] }),
  x("microsoft.defender_endpoint.determination", "Defender Determination", "threat", "string", "Determination of the alert.", { sampleValues: ["Malware", "SecurityTesting"] }),
  x("microsoft.defender_endpoint.investigationState", "Defender Investigation State", "threat", "string", "State of the automated investigation.", { sampleValues: ["Benign", "PendingApproval", "Running"] }),
  x("microsoft.defender_endpoint.threatFamilyName", "Defender Threat Family", "threat", "string", "Malware family the alert attributes."),
  x("microsoft.defender_endpoint.assignedTo", "Defender Assigned To", "threat", "string", "Analyst the alert is assigned to."),
  x("microsoft.defender_endpoint.evidence.entityType", "Defender Evidence Type", "threat", "string", "Type of the evidence entity.", { sampleValues: ["Process", "File", "User", "Url"] }),
];

// ── Derived views ────────────────────────────────────────────────────────────

/**
 * First segments of every dotted ECS-convention field in the catalog
 * ("source", "process", "threat", …). server/exqlEngine.ts routes a dotted
 * field whose first segment is in this set to the normalized_payload JSONB
 * column (np.<path>), which makes every catalog field queryable in ExQL
 * without a per-field alias entry.
 */
export const ECS_DOTTED_FIELD_FAMILIES: ReadonlySet<string> = new Set([
  ...BUILT_IN_DATA_FIELDS
    .filter((f) => f.fieldName.includes(".") && !f.fieldName.startsWith("@"))
    .map((f) => f.fieldName.split(".")[0].toLowerCase()),
  // Dotless object-typed fields are families too: `labels.<key>` is where the
  // normalizer's residual harvest puts vendor pairs a parser matched but did
  // not lift (see logNormalizer.ts), so `where labels.rule_id = ...` must
  // route to np.labels.rule_id just like any catalogued family.
  ...BUILT_IN_DATA_FIELDS
    .filter((f) => f.dataType === "object" && !f.fieldName.includes("."))
    .map((f) => f.fieldName.toLowerCase()),
]);

/** Catalog size — used by the seed route's response and the docs gate. */
export const BUILT_IN_DATA_FIELD_COUNT = BUILT_IN_DATA_FIELDS.length;

/**
 * Field CAPABILITY — what an analyst can actually do with a catalogued field.
 *
 * The catalog advertises 1,065 names. Until this existed, three surfaces each
 * decided independently what a name meant: the ExQL validator kept its own
 * allow-list, the correlation resolver funnelled every field through a
 * scalar-only conversion, and the Data Fields page listed all of them with no
 * distinction at all. The three disagreed, and the disagreements were silent —
 * an external validation measured 0/41 array and 0/8 object fields matching a
 * rule condition while the editor accepted and enabled those rules, and found
 * `tags` and `labels` listed as searchable while the query validator rejected
 * them as unknown.
 *
 * A capability is derived from the declared dataType, so it cannot drift from
 * the catalog the way a hand-maintained parallel list did:
 *
 *   scalar (string/integer/ip/…) → condition-capable, groupable, searchable
 *   array                        → condition-capable by MEMBER, never groupable
 *   object                       → existence and child paths only, never groupable
 *
 * "Never groupable" is a security property, not an omission. A groupBy or
 * uniqueField key is an ENTITY; stringifying an array or object yields
 * "[object Object]" or a comma-join, collapsing unrelated entities into one
 * bogus group — a distinct-count rule then reads 1 instead of N and a threshold
 * rule lumps unrelated hosts together. scalarKey() in realtimePipeline.ts fails
 * those closed and must keep doing so.
 */
/** Case-folded name → definition. Every capability answer is derived from the
 *  catalog itself, so a new field gets its capability the moment it is added. */
const BUILT_IN_FIELDS_BY_NAME: ReadonlyMap<string, BuiltInDataField> = new Map(
  BUILT_IN_DATA_FIELDS.map((f) => [f.fieldName.toLowerCase(), f] as const),
);

export type FieldValueShape = "scalar" | "array" | "object";

export interface FieldCapability {
  shape: FieldValueShape;
  /** May appear in an ExQL `where` clause at all. */
  searchable: boolean;
  /** May be the field of a correlation-rule condition, for SOME operator. */
  conditionCapable: boolean;
  /** May be a threshold groupBy / uniqueField key. Non-scalars never may. */
  groupable: boolean;
  /**
   * Operators this field's shape supports in a rule condition. A scalar takes
   * every operator; an array takes the text/numeric operators with MEMBER
   * semantics (any member satisfying the test satisfies the condition) plus
   * existence; an object takes existence only — a whole object has no
   * meaningful substring, and serialising one to text so `contains` "works" is
   * how a rule comes to match on JSON punctuation.
   */
  operators: "all" | "member" | "existence";
}

const ARRAY_MEMBER_OPERATORS: ReadonlySet<string> = new Set([
  "equals", "contains", "contains_any", "starts_with", "ends_with", "regex",
  "in", "in_referenceset", "gt", "lt", "gte", "lte", "exists",
]);

const OBJECT_OPERATORS: ReadonlySet<string> = new Set(["exists"]);

/** Whether the built-in catalogue carries this field name (case-insensitive).
 *  The Sigma importer keeps a catalogued name as itself instead of folding it
 *  into `message`, so an exported ExSIEM rule on `action` or `event.outcome`
 *  comes back on the same field. */
export function isCataloguedField(fieldName: string): boolean {
  return BUILT_IN_FIELDS_BY_NAME.has(String(fieldName ?? "").toLowerCase());
}

/**
 * The catalogue's OWN spelling of a field name, matched case-insensitively.
 *
 * CASE IS DATA in a normalized-payload path. The normalizer stores a vendor's
 * key verbatim — `eventData[k] = String(v)` in server/logNormalizer.ts — so
 * Windows EventData lives at `winlog.event_data.SubjectUserName`, the spelling
 * this catalogue advertises and the one a 4624 record actually carries. A
 * consumer that lowercases the path therefore reads a key that is not there.
 *
 * ExQL did exactly that: `normalizeField` built `np.` + the LOWERCASED name for
 * every dotted family, so 101 of the fields below — the whole
 * 4624/4625/4688/4698 set, SubjectUserName, TargetUserName, LogonType,
 * NewProcessName, CommandLine, ObjectName, ServiceName, TaskName — resolved to
 * `np.winlog.event_data.subjectusername` and matched NOTHING, while the rule
 * engine (resolveEntryField, which uses the text as typed) resolved them. Same
 * catalogue, same family whitelist, two different answers.
 */
export function canonicalCatalogFieldName(fieldName: string): string | undefined {
  return BUILT_IN_FIELDS_BY_NAME.get(String(fieldName ?? "").toLowerCase())?.fieldName;
}

/** The declared shape of a catalogued field, defaulting to scalar for names the
 *  catalog does not carry (custom parser fields, vendor labels). */
export function fieldValueShape(fieldName: string): FieldValueShape {
  // By the catalogue name, or by an ExNorm short name / alias that resolves to
  // one: `email_from` IS email.from.address, a list. Judged as a scalar, the
  // save guard let `email_from not_contains "@corp.com"` through, and the
  // engine then matched every event on it (2026-10-13).
  const en = resolveExNormField(fieldName);
  const f = BUILT_IN_FIELDS_BY_NAME.get(fieldName.toLowerCase())
    ?? (en && !en.column ? BUILT_IN_FIELDS_BY_NAME.get(en.name.toLowerCase()) : undefined);
  if (!f) return "scalar";
  return f.dataType === "array" ? "array" : f.dataType === "object" ? "object" : "scalar";
}

export function fieldCapability(fieldName: string): FieldCapability {
  const shape = fieldValueShape(fieldName);
  if (shape === "array") {
    return { shape, searchable: true, conditionCapable: true, groupable: false, operators: "member" };
  }
  if (shape === "object") {
    return { shape, searchable: true, conditionCapable: true, groupable: false, operators: "existence" };
  }
  return { shape, searchable: true, conditionCapable: true, groupable: true, operators: "all" };
}

/**
 * Whether a rule condition on `fieldName` using `operator` can ever match.
 *
 * Negation operators are deliberately absent from the array/object sets. The
 * engine widens only POSITIVE operators to member semantics — widening a
 * negation would let vendor-supplied array content SATISFY a `not_contains` and
 * SUPPRESS an alert, which is the one direction a detector must never move in.
 * A negation on a non-scalar therefore reads the narrow flat surface, matches
 * nothing there, and is reported here as unsupported rather than left to look
 * as though it were enforcing something.
 */
export function isSupportedConditionOperator(fieldName: string, operator: string): boolean {
  const cap = fieldCapability(fieldName);
  if (cap.operators === "all") return true;
  if (cap.operators === "member") return ARRAY_MEMBER_OPERATORS.has(operator);
  return OBJECT_OPERATORS.has(operator);
}

/** Catalogued fields whose value is an array or an object. The correlation
 *  engine installs member/existence semantics for exactly these, so a rule on
 *  any other field pays no cost at all. */
export const NON_SCALAR_CATALOG_FIELDS: ReadonlyMap<string, FieldValueShape> = new Map(
  BUILT_IN_DATA_FIELDS
    .filter((f) => f.dataType === "array" || f.dataType === "object")
    .map((f) => [f.fieldName.toLowerCase(), f.dataType === "array" ? "array" : "object"] as const),
);

export interface UnsupportedRuleFieldUse {
  field: string;
  /** Operator-shaped uses name the operator; key uses name the slot. */
  use: string;
  reason: string;
}

/**
 * Every way a rule as submitted would be permanently inert, named before it is
 * stored.
 *
 * The engine already fails these closed, which is correct and is not the
 * problem. The problem is that it does so SILENTLY: an analyst picks an array
 * field out of the catalogue, gives it `not_contains`, saves, sees the rule
 * listed as enabled — and is not covered. An external validation found 49
 * catalogued fields in exactly that state. A rule that cannot fire must be
 * refused at the door with the reason, the same way an unknown operator already
 * is (unknownRuleOperators), rather than accepted and quietly disabled.
 *
 * Non-scalar grouping is listed here too. It stays forbidden — an array or
 * object collapsed into an entity key merges unrelated entities and makes a
 * distinct-count rule read 1 instead of N — so the fix is to say so, not to
 * start coercing.
 */
export function unsupportedRuleFieldUses(
  conditions: unknown, groupBy?: unknown, uniqueField?: unknown,
): UnsupportedRuleFieldUse[] {
  const out: UnsupportedRuleFieldUse[] = [];
  if (Array.isArray(conditions)) {
    for (const c of conditions) {
      const field = (c as any)?.field;
      const operator = (c as any)?.operator;
      if (typeof field !== "string" || !field) continue;
      // An absent operator defaults to "contains" in the engine, so judge that.
      const op = typeof operator === "string" && operator ? operator : "contains";
      const cap = fieldCapability(field);
      if (cap.operators === "all" || isSupportedConditionOperator(field, op)) continue;
      out.push({
        field, use: op,
        reason: cap.shape === "array"
          ? `"${field}" holds a list. It matches by MEMBER — ${[...ARRAY_MEMBER_OPERATORS].join(", ")} — and "${op}" is not one of those. A negation over a list is deliberately unsupported: vendor-supplied list content must never be able to satisfy it and suppress an alert.`
          : `"${field}" holds a structured object, which has no members and no meaningful text. It supports "exists" only; use a catalogued child path such as "${field}.<key>" to match a value inside it.`,
      });
    }
  }
  for (const [slot, name] of [["groupBy", groupBy], ["uniqueField", uniqueField]] as const) {
    if (typeof name !== "string" || !name) continue;
    const cap = fieldCapability(name);
    if (cap.groupable) continue;
    out.push({
      field: name, use: slot,
      reason: `"${name}" holds ${cap.shape === "array" ? "a list" : "a structured object"}, which cannot be an entity key: collapsing it into one would merge unrelated entities, so a distinct count reads 1 instead of N and a threshold groups unrelated hosts together. Group by a scalar field instead.`,
    });
  }
  return out;
}

/**
 * Catalogued non-scalar fields with NO dot in their name — today `tags` (array)
 * and `labels` (object). They sit at the ROOT of the normalized tree rather than
 * under a family, so the dotted-family routing rule never reached them: the
 * catalogue listed both as built-in searchable system fields while the ExQL
 * validator rejected both as unknown, which is the one pair of the 1,065 that
 * failed (V87-002). An analyst discovering a field from the catalogue got
 * "unknown field" from the search bar.
 */
export const DOTLESS_NON_SCALAR_CATALOG_FIELDS: ReadonlySet<string> = new Set(
  [...NON_SCALAR_CATALOG_FIELDS.keys()].filter((n) => !n.includes(".")),
);
