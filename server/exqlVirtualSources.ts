/**
 * What a log-family word stands for on security_logs.
 *
 * `firewall`, `auth`, `blocked`, `dns`, `fortigate` and the other routing words
 * the ExQL parser recognises become a `_virtual_<family>` filter; this is the
 * SQL each one means. It lived inline in the executor, which made it reachable
 * from exactly one place. A bare keyword that is also a family word
 * (exqlKeywordSearch.ts) needs the same condition OR-ed with its text match, so
 * the table is a function here and the executor calls it too: one definition.
 *
 * It is a TABLE, not a switch of SQL builders, because the historical tiers
 * need it as well (EXSIEM-109-008). ClickHouse and the cold archive hand back
 * rows the hot tier's SQL never sees, and the fan-out re-checks those rows in
 * memory (filterTierRows). A family was the one predicate it could not re-check
 * — the condition existed only as SQL — so it passed every historical row: a
 * 95-day `Firewall` search returned the DNS and SSH events of the older window
 * too, while the hot window was filtered. Every family term reads one column
 * the historical rows carry under the same name, so the table is evaluated
 * twice from the same entries: as SQL (virtualSourceCondition) and against a
 * row (virtualSourceMatches), with PostgreSQL's ILIKE and `=` semantics.
 * tests/a-log-family-holds-on-every-tier.test.ts holds the two to each other
 * against PostgreSQL itself, for every family.
 */
import { securityLogs } from "@shared/schema";
import { eq as sqlEq, or, ilike as sqlIlike, type SQL } from "drizzle-orm";

/** The security_logs columns a family reads — named as hot rows and historical-tier rows both carry them. */
export type FamilyColumn = "source" | "category" | "protocol" | "message" | "action" | "level" | "user";
/** One alternative of a family: `column ILIKE pattern`, or `column = value`. */
export interface FamilyTerm { column: FamilyColumn; op: "ilike" | "eq"; value: string }
const ilike = (column: FamilyColumn, value: string): FamilyTerm => ({ column, op: "ilike", value });
const eq = (column: FamilyColumn, value: string): FamilyTerm => ({ column, op: "eq", value });

/** Every family: its terms, OR-ed. */
export const VIRTUAL_SOURCE_FAMILIES: Readonly<Record<string, readonly FamilyTerm[]>> = {
  _virtual_auth: [
    ilike("source", "%auth%"), ilike("category", "%auth%"),
    ilike("source", "%login%"), ilike("source", "%ldap%"),
    ilike("source", "%sso%"), ilike("source", "%kerberos%"),
    ilike("category", "%authentication%"), ilike("source", "%pam%"),
  ],
  _virtual_firewall: [
    ilike("source", "%firewall%"), ilike("category", "%firewall%"),
    ilike("source", "%iptables%"), ilike("source", "%pf%"),
    ilike("source", "%nftables%"), ilike("source", "%fortinet%"),
    ilike("source", "%palo%"), ilike("source", "%cisco%"),
    // Parsers that name the product, under category "network": FortiGate logs
    // (source "fortigate") were not firewall logs to "firewall blocked".
    ilike("source", "%fortigate%"), ilike("source", "checkpoint"),
    ilike("source", "%juniper-srx%"), ilike("source", "%sonicwall%"),
    ilike("source", "%sophos-xg%"), ilike("source", "%watchguard%"),
    ilike("source", "%firepower%"), ilike("source", "%opnsense%"),
  ],
  _virtual_web: [
    ilike("source", "%proxy%"), ilike("category", "%web%"),
    ilike("source", "%nginx%"), ilike("source", "%apache%"),
    ilike("source", "%squid%"), ilike("source", "%bluecoat%"),
    ilike("protocol", "%http%"), ilike("category", "%proxy%"),
  ],
  _virtual_dns: [
    eq("protocol", "dns"), ilike("source", "%dns%"),
    ilike("category", "%dns%"), ilike("source", "%bind%"),
    ilike("source", "%named%"), ilike("source", "%dnsmasq%"),
  ],
  _virtual_endpoint: [
    ilike("source", "%endpoint%"), ilike("category", "%endpoint%"),
    ilike("source", "%edr%"), ilike("source", "%crowdstrike%"),
    ilike("source", "%defender%"), ilike("source", "%carbon%"),
    ilike("source", "%sysmon%"), ilike("category", "%host%"),
    ilike("source", "%sentinelone%"), ilike("source", "%sentinel_one%"),
    ilike("source", "%s1_edr%"), ilike("source", "%falcon%"),
    ilike("source", "%cylance%"), ilike("source", "%cybereason%"),
    ilike("source", "%trellix%"), ilike("source", "%cbr%"),
  ],
  _virtual_cloud: [
    ilike("source", "%cloud%"), ilike("category", "%cloud%"),
    ilike("source", "%aws%"), ilike("source", "%azure%"),
    ilike("source", "%gcp%"), ilike("source", "%cloudtrail%"),
    ilike("source", "%o365%"), ilike("source", "%okta%"),
  ],
  _virtual_email: [
    ilike("source", "%mail%"), ilike("category", "%email%"),
    ilike("source", "%smtp%"), ilike("source", "%exchange%"),
    ilike("source", "%postfix%"), ilike("source", "%sendmail%"),
    ilike("category", "%mail%"), ilike("protocol", "smtp"),
    ilike("source", "%proofpoint%"), ilike("source", "%mimecast%"),
    ilike("source", "%abnormal%"), ilike("source", "%barracuda%"),
    ilike("source", "%ironport%"), ilike("source", "%mdo%"),
  ],
  _virtual_vpn: [
    ilike("source", "%vpn%"), ilike("category", "%vpn%"),
    ilike("source", "%openvpn%"), ilike("source", "%wireguard%"),
    ilike("source", "%anyconnect%"), ilike("protocol", "ipsec"),
  ],
  _virtual_database: [
    ilike("source", "%database%"), ilike("category", "%database%"),
    ilike("source", "%mysql%"), ilike("source", "%postgres%"),
    ilike("source", "%oracle%"), ilike("source", "%mssql%"),
    ilike("source", "%mongodb%"), ilike("category", "%sql%"),
  ],
  _virtual_malware: [
    ilike("category", "%malware%"), ilike("category", "%virus%"),
    ilike("category", "%ransomware%"), ilike("category", "%trojan%"),
    ilike("source", "%antivirus%"), ilike("source", "%av%"),
    ilike("category", "%threat%"), ilike("category", "%infection%"),
  ],
  _virtual_intrusion: [
    ilike("source", "%ids%"), ilike("source", "%ips%"),
    ilike("category", "%intrusion%"), ilike("source", "%snort%"),
    ilike("source", "%suricata%"), ilike("source", "%zeek%"),
    ilike("category", "%exploit%"), ilike("category", "%attack%"),
    ilike("source", "%darktrace%"), ilike("source", "%vectra%"),
    ilike("source", "%extrahop%"), ilike("source", "%corelight%"),
    ilike("source", "%sourcefire%"), ilike("source", "%stealthwatch%"),
  ],
  _virtual_phishing: [
    ilike("category", "%phishing%"), ilike("category", "%phish%"),
    ilike("message", "%phishing%"), ilike("source", "%proofpoint%"),
    ilike("category", "%spear%"), ilike("category", "%social%"),
  ],
  _virtual_waf: [
    ilike("source", "%waf%"), ilike("category", "%waf%"),
    ilike("source", "%modsecurity%"), ilike("source", "%cloudflare%"),
    ilike("source", "%imperva%"), ilike("source", "%f5%"),
    ilike("category", "%web.application%"), ilike("source", "%akamai%"),
  ],
  _virtual_dlp: [
    ilike("source", "%dlp%"), ilike("category", "%dlp%"),
    ilike("category", "%data.loss%"), ilike("source", "%symantec%"),
    ilike("category", "%data.leak%"), ilike("source", "%forcepoint%"),
  ],
  _virtual_vuln: [
    ilike("source", "%nessus%"), ilike("source", "%qualys%"),
    ilike("source", "%openvas%"), ilike("source", "%rapid7%"),
    ilike("category", "%vulnerability%"), ilike("source", "%tenable%"),
    ilike("category", "%vuln%"), ilike("source", "%nexpose%"),
  ],
  _virtual_container: [
    ilike("source", "%docker%"), ilike("source", "%kubernetes%"),
    ilike("source", "%k8s%"), ilike("source", "%container%"),
    ilike("category", "%container%"), ilike("source", "%kubelet%"),
    ilike("source", "%podman%"), ilike("source", "%containerd%"),
    ilike("source", "%eks%"), ilike("source", "%gke%"),
    ilike("source", "%aks%"), ilike("source", "%openshift%"),
    ilike("source", "%rancher%"), ilike("source", "%istio%"),
    ilike("source", "%envoy%"), ilike("source", "%cilium%"),
  ],
  _virtual_winlog: [
    ilike("source", "%windows%"), ilike("source", "%winlog%"),
    ilike("source", "%eventlog%"), ilike("source", "%winevent%"),
    ilike("source", "%Security%"), ilike("source", "%System%"),
    ilike("source", "%Application%"), ilike("source", "%powershell%"),
  ],
  _virtual_sysmon: [
    ilike("source", "%sysmon%"), ilike("source", "%Microsoft-Windows-Sysmon%"),
    ilike("category", "%sysmon%"), ilike("message", "%ProcessCreate%"),
  ],
  _virtual_linux: [
    ilike("source", "%syslog%"), ilike("source", "%linux%"),
    ilike("source", "%journald%"), ilike("source", "%rsyslog%"),
    ilike("source", "%auditd%"), ilike("source", "%kern%"),
    ilike("source", "%systemd%"), ilike("source", "%dmesg%"),
  ],
  _virtual_netflow: [
    ilike("source", "%netflow%"), ilike("category", "%netflow%"),
    ilike("source", "%ipfix%"), ilike("source", "%sflow%"),
    ilike("category", "%flow%"), ilike("source", "%flow%"),
    eq("protocol", "netflow"),
  ],
  _virtual_application: [
    ilike("source", "%application%"), ilike("category", "%application%"),
    ilike("source", "%app%"), ilike("source", "%tomcat%"),
    ilike("source", "%jboss%"), ilike("source", "%iis%"),
  ],
  _virtual_iam: [
    ilike("source", "%iam%"), ilike("category", "%iam%"),
    ilike("source", "%identity%"), ilike("source", "%activedirectory%"),
    ilike("source", "%azuread%"), ilike("category", "%privilege%"),
    ilike("source", "%group.policy%"), ilike("source", "%okta%"),
  ],
  _virtual_audit: [
    ilike("source", "%audit%"), ilike("category", "%audit%"),
    ilike("source", "%auditd%"), ilike("category", "%compliance%"),
    ilike("source", "%compliance%"), ilike("category", "%change%"),
  ],
  _virtual_cdn: [
    ilike("source", "%cdn%"), ilike("category", "%cdn%"),
    ilike("source", "%cloudfront%"), ilike("source", "%fastly%"),
    ilike("source", "%akamai%"), ilike("source", "%cloudflare%"),
  ],
  _virtual_api: [
    ilike("source", "%api%"), ilike("category", "%api%"),
    ilike("source", "%api.gateway%"), ilike("source", "%kong%"),
    ilike("source", "%apigee%"), ilike("source", "%aws.api%"),
  ],
  _virtual_osquery: [
    ilike("source", "%osquery%"), ilike("category", "%osquery%"),
    ilike("source", "%kolide%"), ilike("source", "%fleet%"),
  ],
  _virtual_ssh: [
    eq("protocol", "ssh"), ilike("source", "%ssh%"),
    ilike("source", "%sftp%"), ilike("source", "%openssh%"),
    ilike("category", "%ssh%"), ilike("message", "%ssh%"),
  ],
  _virtual_rdp: [
    eq("protocol", "rdp"), ilike("source", "%rdp%"),
    ilike("source", "%remote%desktop%"), ilike("category", "%rdp%"),
    ilike("message", "%rdp%"), ilike("source", "%termserv%"),
  ],
  _virtual_smb: [
    eq("protocol", "smb"), ilike("source", "%smb%"),
    ilike("source", "%cifs%"), ilike("category", "%smb%"),
    ilike("message", "%smb%"), ilike("source", "%samba%"),
  ],
  _virtual_ftp: [
    eq("protocol", "ftp"), ilike("source", "%ftp%"),
    ilike("source", "%vsftpd%"), ilike("category", "%ftp%"),
    ilike("message", "%ftp%"), ilike("source", "%proftpd%"),
  ],
  _virtual_telnet: [
    eq("protocol", "telnet"), ilike("source", "%telnet%"),
    ilike("category", "%telnet%"), ilike("message", "%telnet%"),
  ],
  _virtual_ldap: [
    eq("protocol", "ldap"), ilike("source", "%ldap%"),
    ilike("source", "%activedirectory%"), ilike("source", "%ad.%"),
    ilike("category", "%ldap%"), ilike("category", "%directory%"),
    ilike("source", "%dc.%"), ilike("message", "%ldap%"),
  ],
  _virtual_kerberos: [
    eq("protocol", "kerberos"), ilike("source", "%kerberos%"),
    ilike("category", "%kerberos%"), ilike("message", "%kerberos%"),
    ilike("message", "%ticket%"), ilike("message", "%krb5%"),
  ],
  _virtual_saml: [
    ilike("source", "%saml%"), ilike("category", "%saml%"),
    ilike("source", "%sso%"), ilike("category", "%sso%"),
    ilike("source", "%adfs%"), ilike("message", "%saml%"),
    ilike("source", "%shibboleth%"), ilike("source", "%onelogin%"),
  ],
  _virtual_oauth: [
    ilike("source", "%oauth%"), ilike("category", "%oauth%"),
    ilike("source", "%oidc%"), ilike("message", "%oauth%"),
    ilike("message", "%access_token%"), ilike("message", "%refresh_token%"),
  ],
  _virtual_aws: [
    ilike("source", "%aws%"), ilike("source", "%cloudtrail%"),
    ilike("category", "%aws%"), ilike("source", "%amazon%"),
    ilike("source", "%s3%"), ilike("source", "%ec2%"),
    ilike("source", "%iam%aws%"), ilike("message", "%amazonaws%"),
  ],
  _virtual_azure: [
    ilike("source", "%azure%"), ilike("source", "%azuread%"),
    ilike("category", "%azure%"), ilike("source", "%microsoft%"),
    ilike("source", "%entra%"), ilike("source", "%defender%"),
    ilike("message", "%azure%"), ilike("source", "%sentinel%"),
  ],
  _virtual_gcp: [
    ilike("source", "%gcp%"), ilike("source", "%googlecloud%"),
    ilike("category", "%gcp%"), ilike("source", "%bigquery%"),
    ilike("message", "%googleapis%"), ilike("source", "%gke%"),
  ],
  _virtual_o365: [
    ilike("source", "%o365%"), ilike("source", "%office365%"),
    ilike("source", "%microsoft365%"), ilike("category", "%o365%"),
    ilike("source", "%exchange%"), ilike("source", "%sharepoint%"),
    ilike("source", "%teams%"), ilike("message", "%office365%"),
  ],
  _virtual_gsuite: [
    ilike("source", "%gsuite%"), ilike("source", "%google_workspace%"),
    ilike("source", "%workspace%"), ilike("category", "%gsuite%"),
    ilike("message", "%google.com%"), ilike("source", "%gmail%"),
  ],
  _virtual_powershell: [
    ilike("source", "%powershell%"), ilike("category", "%powershell%"),
    ilike("source", "%pwsh%"), ilike("message", "%powershell%"),
    ilike("message", "%ps1%"), ilike("message", "%ScriptBlock%"),
  ],
  _virtual_registry: [
    ilike("source", "%registry%"), ilike("category", "%registry%"),
    ilike("message", "%registry%"), ilike("message", "%HKEY%"),
    ilike("message", "%HKLM%"), ilike("message", "%HKCU%"),
    ilike("source", "%regedit%"),
  ],
  _virtual_wmi: [
    ilike("source", "%wmi%"), ilike("category", "%wmi%"),
    ilike("message", "%wmi%"), ilike("message", "%WMI%"),
    ilike("message", "%CIMSession%"), ilike("source", "%winmgmt%"),
  ],
  _virtual_scheduler: [
    ilike("source", "%scheduler%"), ilike("category", "%scheduled%"),
    ilike("source", "%task%"), ilike("message", "%schtasks%"),
    ilike("source", "%cron%"), ilike("message", "%crontab%"),
    ilike("message", "%Task Scheduler%"),
  ],
  _virtual_dhcp: [
    eq("protocol", "dhcp"), ilike("source", "%dhcp%"),
    ilike("category", "%dhcp%"), ilike("message", "%dhcp%"),
    ilike("message", "%DHCPACK%"), ilike("message", "%DHCPREQUEST%"),
  ],
  _virtual_ntp: [
    eq("protocol", "ntp"), ilike("source", "%ntp%"),
    ilike("category", "%ntp%"), ilike("message", "%ntp%"),
  ],
  _virtual_tor: [
    ilike("source", "%tor%"), ilike("category", "%tor%"),
    ilike("message", "%tor%"), ilike("message", "%onion%"),
    ilike("message", "%exit.node%"), ilike("category", "%anonymous%"),
  ],
  _virtual_honeypot: [
    ilike("source", "%honeypot%"), ilike("category", "%honeypot%"),
    ilike("source", "%canary%"), ilike("source", "%deception%"),
    ilike("source", "%canarytokens%"), ilike("source", "%thinkst%"),
    ilike("message", "%honeypot%"),
  ],
  _virtual_threats: [
    ilike("category", "%threat%"), eq("level", "error"), // the enum is error/warn/info/debug: `critical`/`high` matched nothing (2026-10-13)
    ilike("source", "%misp%"), ilike("source", "%opencti%"),
    ilike("source", "%threatconnect%"), ilike("source", "%anomali%"),
    ilike("source", "%recorded_future%"), ilike("source", "%virustotal%"),
    ilike("source", "%greynoise%"), ilike("source", "%shodan%"),
    ilike("category", "%threat_intel%"), ilike("category", "%ioc%"),
  ],
  _virtual_anomalies: [
    ilike("source", "%ueba%"), ilike("category", "%anomal%"),
    ilike("source", "%anomal%"), ilike("category", "%behavioral%"),
    ilike("source", "%behavioral%"), ilike("category", "%ueba%"),
  ],
  _virtual_blocked: [
    eq("action", "block"), eq("action", "deny"),
    eq("action", "drop"), eq("action", "reject"),
    ilike("message", "%blocked%"), ilike("message", "%denied%"),
  ],
  _virtual_failed: [
    eq("action", "fail"), eq("level", "error"),
    ilike("message", "%failed%"), ilike("message", "%failure%"),
    ilike("message", "%error%"), eq("action", "reject"),
  ],
  _virtual_privileged: [
    ilike("message", "%sudo%"), ilike("message", "%privilege%"),
    ilike("message", "%elevated%"), ilike("message", "%runas%"),
    ilike("category", "%privilege%"), ilike("message", "%UAC%"),
    ilike("source", "%cyberark%"), ilike("source", "%beyondtrust%"),
    ilike("source", "%privileged%"), ilike("source", "%pam%"),
  ],
  _virtual_admin: [
    ilike("user", "%admin%"), ilike("user", "%administrator%"),
    ilike("message", "%admin%"), ilike("category", "%admin%"),
    ilike("user", "%root%"), ilike("user", "%superuser%"),
  ],
  _virtual_scanning: [
    ilike("category", "%scan%"), ilike("category", "%recon%"),
    ilike("message", "%nmap%"), ilike("message", "%scan%"),
    ilike("source", "%nmap%"), ilike("category", "%discovery%"),
    ilike("message", "%masscan%"), ilike("message", "%zmap%"),
  ],
  _virtual_bruteforce: [
    ilike("category", "%brute%"), ilike("message", "%brute%"),
    ilike("message", "%spray%"), ilike("category", "%spray%"),
    ilike("message", "%multiple.*fail%"), ilike("category", "%bruteforce%"),
  ],
  _virtual_lateral: [
    ilike("category", "%lateral%"), ilike("message", "%lateral%"),
    ilike("category", "%pivot%"), ilike("message", "%pass.the%"),
    ilike("message", "%pth%"), ilike("category", "%movement%"),
  ],
  _virtual_exfil: [
    ilike("category", "%exfil%"), ilike("message", "%exfil%"),
    ilike("category", "%data.loss%"), ilike("category", "%egress%"),
    ilike("message", "%exfiltrat%"), ilike("category", "%theft%"),
  ],
  _virtual_c2: [
    ilike("category", "%c2%"), ilike("category", "%beacon%"),
    ilike("message", "%beacon%"), ilike("category", "%command.control%"),
    ilike("message", "%c2%"), ilike("category", "%cobalt%"),
  ],
  _virtual_ransomware: [
    ilike("category", "%ransomware%"), ilike("message", "%ransomware%"),
    ilike("message", "%encrypt%"), ilike("category", "%ransom%"),
    ilike("message", "%bitcoin%"), ilike("message", "%decrypt%"),
  ],
  _virtual_exploit: [
    ilike("category", "%exploit%"), ilike("message", "%exploit%"),
    ilike("category", "%shellcode%"), ilike("message", "%shellcode%"),
    ilike("category", "%overflow%"), ilike("message", "%overflow%"),
  ],
  _virtual_zeroday: [
    ilike("category", "%zeroday%"), ilike("message", "%zero.day%"),
    ilike("category", "%0day%"), ilike("message", "%unknown.vuln%"),
    ilike("category", "%unpatched%"),
  ],
  _virtual_spam: [
    ilike("category", "%spam%"), ilike("message", "%spam%"),
    ilike("source", "%spam%"), ilike("category", "%bulk%"),
  ],
  _virtual_miner: [
    ilike("category", "%miner%"), ilike("message", "%miner%"),
    ilike("message", "%cryptominer%"), ilike("message", "%monero%"),
    ilike("message", "%stratum%"), ilike("category", "%cryptojack%"),
  ],
  _virtual_backdoor: [
    ilike("category", "%backdoor%"), ilike("message", "%backdoor%"),
    ilike("category", "%rat%"), ilike("message", "%remote.access%"),
    ilike("category", "%trojan%"), ilike("message", "%implant%"),
  ],
  _virtual_pentest: [
    ilike("source", "%pentest%"), ilike("category", "%pentest%"),
    ilike("message", "%red.team%"), ilike("source", "%metasploit%"),
    ilike("message", "%cobalt.strike%"),
  ],
  _virtual_insider: [
    ilike("category", "%insider%"), ilike("message", "%insider%"),
    ilike("category", "%insider.threat%"), ilike("category", "%disgruntled%"),
  ],
  _virtual_supply_chain: [
    ilike("category", "%supply.chain%"), ilike("message", "%supply.chain%"),
    ilike("category", "%third.party%"), ilike("category", "%vendor%"),
    ilike("message", "%vendor%"),
  ],
  _virtual_storage: [
    ilike("source", "%s3%"), ilike("source", "%blob%"),
    ilike("source", "%gcs%"), ilike("category", "%storage%"),
    ilike("source", "%storage%"), ilike("message", "%bucket%"),
  ],
  _virtual_serverless: [
    ilike("source", "%lambda%"), ilike("source", "%function%"),
    ilike("category", "%serverless%"), ilike("source", "%faas%"),
    ilike("message", "%lambda%"), ilike("source", "%cloud.function%"),
  ],
  _virtual_secrets: [
    ilike("source", "%vault%"), ilike("category", "%secret%"),
    ilike("source", "%secret%"), ilike("message", "%secrets%"),
    ilike("source", "%hsm%"), ilike("category", "%key.management%"),
  ],
  _virtual_compliance: [
    ilike("category", "%compliance%"), ilike("source", "%compliance%"),
    ilike("category", "%pci%"), ilike("category", "%hipaa%"),
    ilike("category", "%gdpr%"), ilike("category", "%sox%"),
  ],
  _virtual_mobile: [
    ilike("source", "%mdm%"), ilike("category", "%mobile%"),
    ilike("source", "%mobile%"), ilike("category", "%byod%"),
    ilike("source", "%jamf%"), ilike("source", "%intune%"),
  ],
  _virtual_printer: [
    ilike("source", "%print%"), ilike("category", "%print%"),
    ilike("source", "%cups%"), ilike("message", "%printer%"),
    ilike("source", "%spoolsv%"),
  ],
  _virtual_ot: [
    ilike("source", "%scada%"), ilike("category", "%ot%"),
    ilike("source", "%ics%"), ilike("category", "%scada%"),
    ilike("source", "%modbus%"), ilike("source", "%profinet%"),
    ilike("category", "%industrial%"),
  ],
  _virtual_helpdesk: [
    ilike("source", "%helpdesk%"), ilike("source", "%servicenow%"),
    ilike("source", "%jira%"), ilike("category", "%ticket%"),
    ilike("source", "%zendesk%"), ilike("source", "%freshservice%"),
  ],
  _virtual_devops: [
    ilike("source", "%github%"), ilike("source", "%gitlab%"),
    ilike("source", "%jenkins%"), ilike("source", "%cicd%"),
    ilike("category", "%devops%"), ilike("source", "%bitbucket%"),
    ilike("source", "%pipeline%"),
  ],
  _virtual_chat: [
    ilike("source", "%slack%"), ilike("source", "%teams%"),
    ilike("source", "%discord%"), ilike("category", "%chat%"),
    ilike("source", "%mattermost%"), ilike("source", "%webex%"),
  ],
  _virtual_backup: [
    ilike("source", "%backup%"), ilike("category", "%backup%"),
    ilike("source", "%veeam%"), ilike("source", "%commvault%"),
    ilike("message", "%snapshot%"), ilike("source", "%restore%"),
  ],
  _virtual_devsecops: [
    ilike("source", "%github%"), ilike("source", "%gitlab%"),
    ilike("source", "%jenkins%"), ilike("source", "%circleci%"),
    ilike("source", "%azure_devops%"), ilike("source", "%bitbucket%"),
    ilike("category", "%devsecops%"), ilike("category", "%cicd%"),
    ilike("source", "%sonarqube%"), ilike("source", "%snyk%"),
    ilike("message", "%pipeline%"), ilike("message", "%commit%"),
    ilike("source", "%jfrog%"), ilike("source", "%artifactory%"),
  ],
  _virtual_business: [
    ilike("source", "%servicenow%"), ilike("source", "%workday%"),
    ilike("source", "%salesforce%"), ilike("source", "%sap%"),
    ilike("source", "%dynamics%"), ilike("source", "%oracle_hrms%"),
    ilike("category", "%itsm%"), ilike("category", "%hrms%"),
  ],
  _virtual_data_protection: [
    ilike("source", "%dlp%"), ilike("source", "%varonis%"),
    ilike("source", "%symantec_dlp%"), ilike("source", "%forcepoint%"),
    ilike("source", "%purview%"), ilike("source", "%digital_guardian%"),
    ilike("category", "%dlp%"), ilike("category", "%data_protection%"),
    ilike("message", "%data_loss%"), ilike("message", "%exfiltration%"),
  ],
  _virtual_deception: [
    ilike("source", "%honeypot%"), ilike("source", "%honeytoken%"),
    ilike("source", "%attivo%"), ilike("source", "%illusive%"),
    ilike("source", "%canary%"), ilike("category", "%deception%"),
    ilike("message", "%honeypot%"), ilike("message", "%decoy%"),
  ],
  _virtual_physical: [
    ilike("source", "%lenel%"), ilike("source", "%genetec%"),
    ilike("source", "%ccure%"), ilike("source", "%badge%"),
    ilike("source", "%pacs%"), ilike("category", "%physical%"),
    ilike("message", "%badge_access%"), ilike("message", "%door_access%"),
  ],
  _virtual_network: [
    ilike("source", "%router%"), ilike("source", "%switch%"),
    ilike("source", "%meraki%"), ilike("source", "%catalyst%"),
    ilike("source", "%aruba%"), ilike("category", "%network%"),
    ilike("source", "%extreme%"), ilike("source", "%juniper%"),
    ilike("source", "%cisco_ios%"), ilike("source", "%velocloud%"),
  ],
};

function familyTerms(field: string): readonly FamilyTerm[] | undefined {
  return Object.prototype.hasOwnProperty.call(VIRTUAL_SOURCE_FAMILIES, field) ? VIRTUAL_SOURCE_FAMILIES[field] : undefined;
}

/** The condition for one `_virtual_*` filter field, or undefined for a field this table does not define. */
export function virtualSourceCondition(field: string): SQL | undefined {
  const terms = familyTerms(field);
  if (!terms) return undefined;
  return or(...terms.map((t) => t.op === "ilike" ? sqlIlike(securityLogs[t.column], t.value) : sqlEq(securityLogs[t.column], t.value)));
}

const likeCache = new Map<string, RegExp>();
/**
 * A LIKE pattern as PostgreSQL reads it: `%` any run of characters, `_` exactly
 * one, a backslash makes the next character literal, everything else literal;
 * anchored at both ends. ILIKE is the case-insensitive form.
 */
export function likePatternRegExp(pattern: string): RegExp {
  let re = likeCache.get(pattern);
  if (re) return re;
  let src = "";
  for (let i = 0; i < pattern.length; i++) {
    let c = pattern[i];
    if (c === "\\" && i + 1 < pattern.length) c = pattern[++i];
    else if (c === "%") { src += "[\\s\\S]*"; continue; }
    else if (c === "_") { src += "[\\s\\S]"; continue; }
    src += c.replace(/[\\^$.*+?()[\]{}|]/g, "\\$&");
  }
  re = new RegExp(`^${src}$`, "iu");
  likeCache.set(pattern, re);
  return re;
}

/**
 * One family against one row the SQL did not serve (a ClickHouse or cold-archive
 * row): true when some term holds, false when none does, undefined for a field
 * this table does not define — the hot tier applies no condition for one either.
 * A missing column is SQL NULL, which satisfies no term, as in PostgreSQL.
 */
export function virtualSourceMatches(row: Readonly<Record<string, unknown>>, field: string): boolean | undefined {
  const terms = familyTerms(field);
  if (!terms) return undefined;
  return terms.some((t) => {
    const v = row[t.column];
    if (v == null) return false;
    return t.op === "eq" ? String(v) === t.value : likePatternRegExp(t.value).test(String(v));
  });
}
