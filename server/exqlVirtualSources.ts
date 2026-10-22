/**
 * What a log-family word stands for on security_logs.
 *
 * `firewall`, `auth`, `blocked`, `dns`, `fortigate` and the other routing words
 * the ExQL parser recognises become a `_virtual_<family>` filter; this is the
 * SQL each one means. It lived inline in the executor, which made it reachable
 * from exactly one place. A bare keyword that is also a family word
 * (exqlKeywordSearch.ts) needs the same condition OR-ed with its text match, so
 * the table is a function here and the executor calls it too: one definition.
 */
import { securityLogs } from "@shared/schema";
import { eq, or, ilike, type SQL } from "drizzle-orm";

/** The condition for one `_virtual_*` filter field, or undefined for a field this table does not define. */
export function virtualSourceCondition(field: string): SQL | undefined {
  switch (field) {
    case "_virtual_auth":
      return or(
        ilike(securityLogs.source, "%auth%"), ilike(securityLogs.category, "%auth%"),
        ilike(securityLogs.source, "%login%"), ilike(securityLogs.source, "%ldap%"),
        ilike(securityLogs.source, "%sso%"), ilike(securityLogs.source, "%kerberos%"),
        ilike(securityLogs.category, "%authentication%"), ilike(securityLogs.source, "%pam%"),
      );
    case "_virtual_firewall":
      return or(
        ilike(securityLogs.source, "%firewall%"), ilike(securityLogs.category, "%firewall%"),
        ilike(securityLogs.source, "%iptables%"), ilike(securityLogs.source, "%pf%"),
        ilike(securityLogs.source, "%nftables%"), ilike(securityLogs.source, "%fortinet%"),
        ilike(securityLogs.source, "%palo%"), ilike(securityLogs.source, "%cisco%"),
      );
    case "_virtual_web":
      return or(
        ilike(securityLogs.source, "%proxy%"), ilike(securityLogs.category, "%web%"),
        ilike(securityLogs.source, "%nginx%"), ilike(securityLogs.source, "%apache%"),
        ilike(securityLogs.source, "%squid%"), ilike(securityLogs.source, "%bluecoat%"),
        ilike(securityLogs.protocol, "%http%"), ilike(securityLogs.category, "%proxy%"),
      );
    case "_virtual_dns":
      return or(
        eq(securityLogs.protocol, "dns"), ilike(securityLogs.source, "%dns%"),
        ilike(securityLogs.category, "%dns%"), ilike(securityLogs.source, "%bind%"),
        ilike(securityLogs.source, "%named%"), ilike(securityLogs.source, "%dnsmasq%"),
      );
    case "_virtual_endpoint":
      return or(
        ilike(securityLogs.source, "%endpoint%"), ilike(securityLogs.category, "%endpoint%"),
        ilike(securityLogs.source, "%edr%"), ilike(securityLogs.source, "%crowdstrike%"),
        ilike(securityLogs.source, "%defender%"), ilike(securityLogs.source, "%carbon%"),
        ilike(securityLogs.source, "%sysmon%"), ilike(securityLogs.category, "%host%"),
        ilike(securityLogs.source, "%sentinelone%"), ilike(securityLogs.source, "%sentinel_one%"),
        ilike(securityLogs.source, "%s1_edr%"), ilike(securityLogs.source, "%falcon%"),
        ilike(securityLogs.source, "%cylance%"), ilike(securityLogs.source, "%cybereason%"),
        ilike(securityLogs.source, "%trellix%"), ilike(securityLogs.source, "%cbr%"),
      );
    case "_virtual_cloud":
      return or(
        ilike(securityLogs.source, "%cloud%"), ilike(securityLogs.category, "%cloud%"),
        ilike(securityLogs.source, "%aws%"), ilike(securityLogs.source, "%azure%"),
        ilike(securityLogs.source, "%gcp%"), ilike(securityLogs.source, "%cloudtrail%"),
        ilike(securityLogs.source, "%o365%"), ilike(securityLogs.source, "%okta%"),
      );
    case "_virtual_email":
      return or(
        ilike(securityLogs.source, "%mail%"), ilike(securityLogs.category, "%email%"),
        ilike(securityLogs.source, "%smtp%"), ilike(securityLogs.source, "%exchange%"),
        ilike(securityLogs.source, "%postfix%"), ilike(securityLogs.source, "%sendmail%"),
        ilike(securityLogs.category, "%mail%"), ilike(securityLogs.protocol, "smtp"),
        ilike(securityLogs.source, "%proofpoint%"), ilike(securityLogs.source, "%mimecast%"),
        ilike(securityLogs.source, "%abnormal%"), ilike(securityLogs.source, "%barracuda%"),
        ilike(securityLogs.source, "%ironport%"), ilike(securityLogs.source, "%mdo%"),
      );
    case "_virtual_vpn":
      return or(
        ilike(securityLogs.source, "%vpn%"), ilike(securityLogs.category, "%vpn%"),
        ilike(securityLogs.source, "%openvpn%"), ilike(securityLogs.source, "%wireguard%"),
        ilike(securityLogs.source, "%anyconnect%"), ilike(securityLogs.protocol, "ipsec"),
      );
    case "_virtual_database":
      return or(
        ilike(securityLogs.source, "%database%"), ilike(securityLogs.category, "%database%"),
        ilike(securityLogs.source, "%mysql%"), ilike(securityLogs.source, "%postgres%"),
        ilike(securityLogs.source, "%oracle%"), ilike(securityLogs.source, "%mssql%"),
        ilike(securityLogs.source, "%mongodb%"), ilike(securityLogs.category, "%sql%"),
      );
    case "_virtual_malware":
      return or(
        ilike(securityLogs.category, "%malware%"), ilike(securityLogs.category, "%virus%"),
        ilike(securityLogs.category, "%ransomware%"), ilike(securityLogs.category, "%trojan%"),
        ilike(securityLogs.source, "%antivirus%"), ilike(securityLogs.source, "%av%"),
        ilike(securityLogs.category, "%threat%"), ilike(securityLogs.category, "%infection%"),
      );
    case "_virtual_intrusion":
      return or(
        ilike(securityLogs.source, "%ids%"), ilike(securityLogs.source, "%ips%"),
        ilike(securityLogs.category, "%intrusion%"), ilike(securityLogs.source, "%snort%"),
        ilike(securityLogs.source, "%suricata%"), ilike(securityLogs.source, "%zeek%"),
        ilike(securityLogs.category, "%exploit%"), ilike(securityLogs.category, "%attack%"),
        ilike(securityLogs.source, "%darktrace%"), ilike(securityLogs.source, "%vectra%"),
        ilike(securityLogs.source, "%extrahop%"), ilike(securityLogs.source, "%corelight%"),
        ilike(securityLogs.source, "%sourcefire%"), ilike(securityLogs.source, "%stealthwatch%"),
      );
    case "_virtual_phishing":
      return or(
        ilike(securityLogs.category, "%phishing%"), ilike(securityLogs.category, "%phish%"),
        ilike(securityLogs.message, "%phishing%"), ilike(securityLogs.source, "%proofpoint%"),
        ilike(securityLogs.category, "%spear%"), ilike(securityLogs.category, "%social%"),
      );
    case "_virtual_waf":
      return or(
        ilike(securityLogs.source, "%waf%"), ilike(securityLogs.category, "%waf%"),
        ilike(securityLogs.source, "%modsecurity%"), ilike(securityLogs.source, "%cloudflare%"),
        ilike(securityLogs.source, "%imperva%"), ilike(securityLogs.source, "%f5%"),
        ilike(securityLogs.category, "%web.application%"), ilike(securityLogs.source, "%akamai%"),
      );
    case "_virtual_dlp":
      return or(
        ilike(securityLogs.source, "%dlp%"), ilike(securityLogs.category, "%dlp%"),
        ilike(securityLogs.category, "%data.loss%"), ilike(securityLogs.source, "%symantec%"),
        ilike(securityLogs.category, "%data.leak%"), ilike(securityLogs.source, "%forcepoint%"),
      );
    case "_virtual_vuln":
      return or(
        ilike(securityLogs.source, "%nessus%"), ilike(securityLogs.source, "%qualys%"),
        ilike(securityLogs.source, "%openvas%"), ilike(securityLogs.source, "%rapid7%"),
        ilike(securityLogs.category, "%vulnerability%"), ilike(securityLogs.source, "%tenable%"),
        ilike(securityLogs.category, "%vuln%"), ilike(securityLogs.source, "%nexpose%"),
      );
    case "_virtual_container":
      return or(
        ilike(securityLogs.source, "%docker%"), ilike(securityLogs.source, "%kubernetes%"),
        ilike(securityLogs.source, "%k8s%"), ilike(securityLogs.source, "%container%"),
        ilike(securityLogs.category, "%container%"), ilike(securityLogs.source, "%kubelet%"),
        ilike(securityLogs.source, "%podman%"), ilike(securityLogs.source, "%containerd%"),
        ilike(securityLogs.source, "%eks%"), ilike(securityLogs.source, "%gke%"),
        ilike(securityLogs.source, "%aks%"), ilike(securityLogs.source, "%openshift%"),
        ilike(securityLogs.source, "%rancher%"), ilike(securityLogs.source, "%istio%"),
        ilike(securityLogs.source, "%envoy%"), ilike(securityLogs.source, "%cilium%"),
      );
    case "_virtual_winlog":
      return or(
        ilike(securityLogs.source, "%windows%"), ilike(securityLogs.source, "%winlog%"),
        ilike(securityLogs.source, "%eventlog%"), ilike(securityLogs.source, "%winevent%"),
        ilike(securityLogs.source, "%Security%"), ilike(securityLogs.source, "%System%"),
        ilike(securityLogs.source, "%Application%"), ilike(securityLogs.source, "%powershell%"),
      );
    case "_virtual_sysmon":
      return or(
        ilike(securityLogs.source, "%sysmon%"), ilike(securityLogs.source, "%Microsoft-Windows-Sysmon%"),
        ilike(securityLogs.category, "%sysmon%"), ilike(securityLogs.message, "%ProcessCreate%"),
      );
    case "_virtual_linux":
      return or(
        ilike(securityLogs.source, "%syslog%"), ilike(securityLogs.source, "%linux%"),
        ilike(securityLogs.source, "%journald%"), ilike(securityLogs.source, "%rsyslog%"),
        ilike(securityLogs.source, "%auditd%"), ilike(securityLogs.source, "%kern%"),
        ilike(securityLogs.source, "%systemd%"), ilike(securityLogs.source, "%dmesg%"),
      );
    case "_virtual_netflow":
      return or(
        ilike(securityLogs.source, "%netflow%"), ilike(securityLogs.category, "%netflow%"),
        ilike(securityLogs.source, "%ipfix%"), ilike(securityLogs.source, "%sflow%"),
        ilike(securityLogs.category, "%flow%"), ilike(securityLogs.source, "%flow%"),
        eq(securityLogs.protocol, "netflow"),
      );
    case "_virtual_application":
      return or(
        ilike(securityLogs.source, "%application%"), ilike(securityLogs.category, "%application%"),
        ilike(securityLogs.source, "%app%"), ilike(securityLogs.source, "%tomcat%"),
        ilike(securityLogs.source, "%jboss%"), ilike(securityLogs.source, "%iis%"),
      );
    case "_virtual_iam":
      return or(
        ilike(securityLogs.source, "%iam%"), ilike(securityLogs.category, "%iam%"),
        ilike(securityLogs.source, "%identity%"), ilike(securityLogs.source, "%activedirectory%"),
        ilike(securityLogs.source, "%azuread%"), ilike(securityLogs.category, "%privilege%"),
        ilike(securityLogs.source, "%group.policy%"), ilike(securityLogs.source, "%okta%"),
      );
    case "_virtual_audit":
      return or(
        ilike(securityLogs.source, "%audit%"), ilike(securityLogs.category, "%audit%"),
        ilike(securityLogs.source, "%auditd%"), ilike(securityLogs.category, "%compliance%"),
        ilike(securityLogs.source, "%compliance%"), ilike(securityLogs.category, "%change%"),
      );
    case "_virtual_cdn":
      return or(
        ilike(securityLogs.source, "%cdn%"), ilike(securityLogs.category, "%cdn%"),
        ilike(securityLogs.source, "%cloudfront%"), ilike(securityLogs.source, "%fastly%"),
        ilike(securityLogs.source, "%akamai%"), ilike(securityLogs.source, "%cloudflare%"),
      );
    case "_virtual_api":
      return or(
        ilike(securityLogs.source, "%api%"), ilike(securityLogs.category, "%api%"),
        ilike(securityLogs.source, "%api.gateway%"), ilike(securityLogs.source, "%kong%"),
        ilike(securityLogs.source, "%apigee%"), ilike(securityLogs.source, "%aws.api%"),
      );
    case "_virtual_osquery":
      return or(
        ilike(securityLogs.source, "%osquery%"), ilike(securityLogs.category, "%osquery%"),
        ilike(securityLogs.source, "%kolide%"), ilike(securityLogs.source, "%fleet%"),
      );
    case "_virtual_ssh":
      return or(
        eq(securityLogs.protocol, "ssh"), ilike(securityLogs.source, "%ssh%"),
        ilike(securityLogs.source, "%sftp%"), ilike(securityLogs.source, "%openssh%"),
        ilike(securityLogs.category, "%ssh%"), ilike(securityLogs.message, "%ssh%"),
      );
    case "_virtual_rdp":
      return or(
        eq(securityLogs.protocol, "rdp"), ilike(securityLogs.source, "%rdp%"),
        ilike(securityLogs.source, "%remote%desktop%"), ilike(securityLogs.category, "%rdp%"),
        ilike(securityLogs.message, "%rdp%"), ilike(securityLogs.source, "%termserv%"),
      );
    case "_virtual_smb":
      return or(
        eq(securityLogs.protocol, "smb"), ilike(securityLogs.source, "%smb%"),
        ilike(securityLogs.source, "%cifs%"), ilike(securityLogs.category, "%smb%"),
        ilike(securityLogs.message, "%smb%"), ilike(securityLogs.source, "%samba%"),
      );
    case "_virtual_ftp":
      return or(
        eq(securityLogs.protocol, "ftp"), ilike(securityLogs.source, "%ftp%"),
        ilike(securityLogs.source, "%vsftpd%"), ilike(securityLogs.category, "%ftp%"),
        ilike(securityLogs.message, "%ftp%"), ilike(securityLogs.source, "%proftpd%"),
      );
    case "_virtual_telnet":
      return or(
        eq(securityLogs.protocol, "telnet"), ilike(securityLogs.source, "%telnet%"),
        ilike(securityLogs.category, "%telnet%"), ilike(securityLogs.message, "%telnet%"),
      );
    case "_virtual_ldap":
      return or(
        eq(securityLogs.protocol, "ldap"), ilike(securityLogs.source, "%ldap%"),
        ilike(securityLogs.source, "%activedirectory%"), ilike(securityLogs.source, "%ad.%"),
        ilike(securityLogs.category, "%ldap%"), ilike(securityLogs.category, "%directory%"),
        ilike(securityLogs.source, "%dc.%"), ilike(securityLogs.message, "%ldap%"),
      );
    case "_virtual_kerberos":
      return or(
        eq(securityLogs.protocol, "kerberos"), ilike(securityLogs.source, "%kerberos%"),
        ilike(securityLogs.category, "%kerberos%"), ilike(securityLogs.message, "%kerberos%"),
        ilike(securityLogs.message, "%ticket%"), ilike(securityLogs.message, "%krb5%"),
      );
    case "_virtual_saml":
      return or(
        ilike(securityLogs.source, "%saml%"), ilike(securityLogs.category, "%saml%"),
        ilike(securityLogs.source, "%sso%"), ilike(securityLogs.category, "%sso%"),
        ilike(securityLogs.source, "%adfs%"), ilike(securityLogs.message, "%saml%"),
        ilike(securityLogs.source, "%shibboleth%"), ilike(securityLogs.source, "%onelogin%"),
      );
    case "_virtual_oauth":
      return or(
        ilike(securityLogs.source, "%oauth%"), ilike(securityLogs.category, "%oauth%"),
        ilike(securityLogs.source, "%oidc%"), ilike(securityLogs.message, "%oauth%"),
        ilike(securityLogs.message, "%access_token%"), ilike(securityLogs.message, "%refresh_token%"),
      );
    case "_virtual_aws":
      return or(
        ilike(securityLogs.source, "%aws%"), ilike(securityLogs.source, "%cloudtrail%"),
        ilike(securityLogs.category, "%aws%"), ilike(securityLogs.source, "%amazon%"),
        ilike(securityLogs.source, "%s3%"), ilike(securityLogs.source, "%ec2%"),
        ilike(securityLogs.source, "%iam%aws%"), ilike(securityLogs.message, "%amazonaws%"),
      );
    case "_virtual_azure":
      return or(
        ilike(securityLogs.source, "%azure%"), ilike(securityLogs.source, "%azuread%"),
        ilike(securityLogs.category, "%azure%"), ilike(securityLogs.source, "%microsoft%"),
        ilike(securityLogs.source, "%entra%"), ilike(securityLogs.source, "%defender%"),
        ilike(securityLogs.message, "%azure%"), ilike(securityLogs.source, "%sentinel%"),
      );
    case "_virtual_gcp":
      return or(
        ilike(securityLogs.source, "%gcp%"), ilike(securityLogs.source, "%googlecloud%"),
        ilike(securityLogs.category, "%gcp%"), ilike(securityLogs.source, "%bigquery%"),
        ilike(securityLogs.message, "%googleapis%"), ilike(securityLogs.source, "%gke%"),
      );
    case "_virtual_o365":
      return or(
        ilike(securityLogs.source, "%o365%"), ilike(securityLogs.source, "%office365%"),
        ilike(securityLogs.source, "%microsoft365%"), ilike(securityLogs.category, "%o365%"),
        ilike(securityLogs.source, "%exchange%"), ilike(securityLogs.source, "%sharepoint%"),
        ilike(securityLogs.source, "%teams%"), ilike(securityLogs.message, "%office365%"),
      );
    case "_virtual_gsuite":
      return or(
        ilike(securityLogs.source, "%gsuite%"), ilike(securityLogs.source, "%google_workspace%"),
        ilike(securityLogs.source, "%workspace%"), ilike(securityLogs.category, "%gsuite%"),
        ilike(securityLogs.message, "%google.com%"), ilike(securityLogs.source, "%gmail%"),
      );
    case "_virtual_powershell":
      return or(
        ilike(securityLogs.source, "%powershell%"), ilike(securityLogs.category, "%powershell%"),
        ilike(securityLogs.source, "%pwsh%"), ilike(securityLogs.message, "%powershell%"),
        ilike(securityLogs.message, "%ps1%"), ilike(securityLogs.message, "%ScriptBlock%"),
      );
    case "_virtual_registry":
      return or(
        ilike(securityLogs.source, "%registry%"), ilike(securityLogs.category, "%registry%"),
        ilike(securityLogs.message, "%registry%"), ilike(securityLogs.message, "%HKEY%"),
        ilike(securityLogs.message, "%HKLM%"), ilike(securityLogs.message, "%HKCU%"),
        ilike(securityLogs.source, "%regedit%"),
      );
    case "_virtual_wmi":
      return or(
        ilike(securityLogs.source, "%wmi%"), ilike(securityLogs.category, "%wmi%"),
        ilike(securityLogs.message, "%wmi%"), ilike(securityLogs.message, "%WMI%"),
        ilike(securityLogs.message, "%CIMSession%"), ilike(securityLogs.source, "%winmgmt%"),
      );
    case "_virtual_scheduler":
      return or(
        ilike(securityLogs.source, "%scheduler%"), ilike(securityLogs.category, "%scheduled%"),
        ilike(securityLogs.source, "%task%"), ilike(securityLogs.message, "%schtasks%"),
        ilike(securityLogs.source, "%cron%"), ilike(securityLogs.message, "%crontab%"),
        ilike(securityLogs.message, "%Task Scheduler%"),
      );
    case "_virtual_dhcp":
      return or(
        eq(securityLogs.protocol, "dhcp"), ilike(securityLogs.source, "%dhcp%"),
        ilike(securityLogs.category, "%dhcp%"), ilike(securityLogs.message, "%dhcp%"),
        ilike(securityLogs.message, "%DHCPACK%"), ilike(securityLogs.message, "%DHCPREQUEST%"),
      );
    case "_virtual_ntp":
      return or(
        eq(securityLogs.protocol, "ntp"), ilike(securityLogs.source, "%ntp%"),
        ilike(securityLogs.category, "%ntp%"), ilike(securityLogs.message, "%ntp%"),
      );
    case "_virtual_tor":
      return or(
        ilike(securityLogs.source, "%tor%"), ilike(securityLogs.category, "%tor%"),
        ilike(securityLogs.message, "%tor%"), ilike(securityLogs.message, "%onion%"),
        ilike(securityLogs.message, "%exit.node%"), ilike(securityLogs.category, "%anonymous%"),
      );
    case "_virtual_honeypot":
      return or(
        ilike(securityLogs.source, "%honeypot%"), ilike(securityLogs.category, "%honeypot%"),
        ilike(securityLogs.source, "%canary%"), ilike(securityLogs.source, "%deception%"),
        ilike(securityLogs.source, "%canarytokens%"), ilike(securityLogs.source, "%thinkst%"),
        ilike(securityLogs.message, "%honeypot%"),
      );
    case "_virtual_threats":
      return or(
        ilike(securityLogs.category, "%threat%"), eq(securityLogs.level, "error"), // the enum is error/warn/info/debug: `critical`/`high` matched nothing (2026-10-13)
        ilike(securityLogs.source, "%misp%"), ilike(securityLogs.source, "%opencti%"),
        ilike(securityLogs.source, "%threatconnect%"), ilike(securityLogs.source, "%anomali%"),
        ilike(securityLogs.source, "%recorded_future%"), ilike(securityLogs.source, "%virustotal%"),
        ilike(securityLogs.source, "%greynoise%"), ilike(securityLogs.source, "%shodan%"),
        ilike(securityLogs.category, "%threat_intel%"), ilike(securityLogs.category, "%ioc%"),
      );
    case "_virtual_anomalies":
      return or(
        ilike(securityLogs.source, "%ueba%"), ilike(securityLogs.category, "%anomal%"),
        ilike(securityLogs.source, "%anomal%"), ilike(securityLogs.category, "%behavioral%"),
        ilike(securityLogs.source, "%behavioral%"), ilike(securityLogs.category, "%ueba%"),
      );
    case "_virtual_blocked":
      return or(
        eq(securityLogs.action, "block"), eq(securityLogs.action, "deny"),
        eq(securityLogs.action, "drop"), eq(securityLogs.action, "reject"),
        ilike(securityLogs.message, "%blocked%"), ilike(securityLogs.message, "%denied%"),
      );
    case "_virtual_failed":
      return or(
        eq(securityLogs.action, "fail"), eq(securityLogs.level, "error"),
        ilike(securityLogs.message, "%failed%"), ilike(securityLogs.message, "%failure%"),
        ilike(securityLogs.message, "%error%"), eq(securityLogs.action, "reject"),
      );
    case "_virtual_privileged":
      return or(
        ilike(securityLogs.message, "%sudo%"), ilike(securityLogs.message, "%privilege%"),
        ilike(securityLogs.message, "%elevated%"), ilike(securityLogs.message, "%runas%"),
        ilike(securityLogs.category, "%privilege%"), ilike(securityLogs.message, "%UAC%"),
        ilike(securityLogs.source, "%cyberark%"), ilike(securityLogs.source, "%beyondtrust%"),
        ilike(securityLogs.source, "%privileged%"), ilike(securityLogs.source, "%pam%"),
      );
    case "_virtual_admin":
      return or(
        ilike(securityLogs.user, "%admin%"), ilike(securityLogs.user, "%administrator%"),
        ilike(securityLogs.message, "%admin%"), ilike(securityLogs.category, "%admin%"),
        ilike(securityLogs.user, "%root%"), ilike(securityLogs.user, "%superuser%"),
      );
    case "_virtual_scanning":
      return or(
        ilike(securityLogs.category, "%scan%"), ilike(securityLogs.category, "%recon%"),
        ilike(securityLogs.message, "%nmap%"), ilike(securityLogs.message, "%scan%"),
        ilike(securityLogs.source, "%nmap%"), ilike(securityLogs.category, "%discovery%"),
        ilike(securityLogs.message, "%masscan%"), ilike(securityLogs.message, "%zmap%"),
      );
    case "_virtual_bruteforce":
      return or(
        ilike(securityLogs.category, "%brute%"), ilike(securityLogs.message, "%brute%"),
        ilike(securityLogs.message, "%spray%"), ilike(securityLogs.category, "%spray%"),
        ilike(securityLogs.message, "%multiple.*fail%"), ilike(securityLogs.category, "%bruteforce%"),
      );
    case "_virtual_lateral":
      return or(
        ilike(securityLogs.category, "%lateral%"), ilike(securityLogs.message, "%lateral%"),
        ilike(securityLogs.category, "%pivot%"), ilike(securityLogs.message, "%pass.the%"),
        ilike(securityLogs.message, "%pth%"), ilike(securityLogs.category, "%movement%"),
      );
    case "_virtual_exfil":
      return or(
        ilike(securityLogs.category, "%exfil%"), ilike(securityLogs.message, "%exfil%"),
        ilike(securityLogs.category, "%data.loss%"), ilike(securityLogs.category, "%egress%"),
        ilike(securityLogs.message, "%exfiltrat%"), ilike(securityLogs.category, "%theft%"),
      );
    case "_virtual_c2":
      return or(
        ilike(securityLogs.category, "%c2%"), ilike(securityLogs.category, "%beacon%"),
        ilike(securityLogs.message, "%beacon%"), ilike(securityLogs.category, "%command.control%"),
        ilike(securityLogs.message, "%c2%"), ilike(securityLogs.category, "%cobalt%"),
      );
    case "_virtual_ransomware":
      return or(
        ilike(securityLogs.category, "%ransomware%"), ilike(securityLogs.message, "%ransomware%"),
        ilike(securityLogs.message, "%encrypt%"), ilike(securityLogs.category, "%ransom%"),
        ilike(securityLogs.message, "%bitcoin%"), ilike(securityLogs.message, "%decrypt%"),
      );
    case "_virtual_exploit":
      return or(
        ilike(securityLogs.category, "%exploit%"), ilike(securityLogs.message, "%exploit%"),
        ilike(securityLogs.category, "%shellcode%"), ilike(securityLogs.message, "%shellcode%"),
        ilike(securityLogs.category, "%overflow%"), ilike(securityLogs.message, "%overflow%"),
      );
    case "_virtual_zeroday":
      return or(
        ilike(securityLogs.category, "%zeroday%"), ilike(securityLogs.message, "%zero.day%"),
        ilike(securityLogs.category, "%0day%"), ilike(securityLogs.message, "%unknown.vuln%"),
        ilike(securityLogs.category, "%unpatched%"),
      );
    case "_virtual_spam":
      return or(
        ilike(securityLogs.category, "%spam%"), ilike(securityLogs.message, "%spam%"),
        ilike(securityLogs.source, "%spam%"), ilike(securityLogs.category, "%bulk%"),
      );
    case "_virtual_miner":
      return or(
        ilike(securityLogs.category, "%miner%"), ilike(securityLogs.message, "%miner%"),
        ilike(securityLogs.message, "%cryptominer%"), ilike(securityLogs.message, "%monero%"),
        ilike(securityLogs.message, "%stratum%"), ilike(securityLogs.category, "%cryptojack%"),
      );
    case "_virtual_backdoor":
      return or(
        ilike(securityLogs.category, "%backdoor%"), ilike(securityLogs.message, "%backdoor%"),
        ilike(securityLogs.category, "%rat%"), ilike(securityLogs.message, "%remote.access%"),
        ilike(securityLogs.category, "%trojan%"), ilike(securityLogs.message, "%implant%"),
      );
    case "_virtual_pentest":
      return or(
        ilike(securityLogs.source, "%pentest%"), ilike(securityLogs.category, "%pentest%"),
        ilike(securityLogs.message, "%red.team%"), ilike(securityLogs.source, "%metasploit%"),
        ilike(securityLogs.message, "%cobalt.strike%"),
      );
    case "_virtual_insider":
      return or(
        ilike(securityLogs.category, "%insider%"), ilike(securityLogs.message, "%insider%"),
        ilike(securityLogs.category, "%insider.threat%"), ilike(securityLogs.category, "%disgruntled%"),
      );
    case "_virtual_supply_chain":
      return or(
        ilike(securityLogs.category, "%supply.chain%"), ilike(securityLogs.message, "%supply.chain%"),
        ilike(securityLogs.category, "%third.party%"), ilike(securityLogs.category, "%vendor%"),
        ilike(securityLogs.message, "%vendor%"),
      );
    case "_virtual_storage":
      return or(
        ilike(securityLogs.source, "%s3%"), ilike(securityLogs.source, "%blob%"),
        ilike(securityLogs.source, "%gcs%"), ilike(securityLogs.category, "%storage%"),
        ilike(securityLogs.source, "%storage%"), ilike(securityLogs.message, "%bucket%"),
      );
    case "_virtual_serverless":
      return or(
        ilike(securityLogs.source, "%lambda%"), ilike(securityLogs.source, "%function%"),
        ilike(securityLogs.category, "%serverless%"), ilike(securityLogs.source, "%faas%"),
        ilike(securityLogs.message, "%lambda%"), ilike(securityLogs.source, "%cloud.function%"),
      );
    case "_virtual_secrets":
      return or(
        ilike(securityLogs.source, "%vault%"), ilike(securityLogs.category, "%secret%"),
        ilike(securityLogs.source, "%secret%"), ilike(securityLogs.message, "%secrets%"),
        ilike(securityLogs.source, "%hsm%"), ilike(securityLogs.category, "%key.management%"),
      );
    case "_virtual_compliance":
      return or(
        ilike(securityLogs.category, "%compliance%"), ilike(securityLogs.source, "%compliance%"),
        ilike(securityLogs.category, "%pci%"), ilike(securityLogs.category, "%hipaa%"),
        ilike(securityLogs.category, "%gdpr%"), ilike(securityLogs.category, "%sox%"),
      );
    case "_virtual_mobile":
      return or(
        ilike(securityLogs.source, "%mdm%"), ilike(securityLogs.category, "%mobile%"),
        ilike(securityLogs.source, "%mobile%"), ilike(securityLogs.category, "%byod%"),
        ilike(securityLogs.source, "%jamf%"), ilike(securityLogs.source, "%intune%"),
      );
    case "_virtual_printer":
      return or(
        ilike(securityLogs.source, "%print%"), ilike(securityLogs.category, "%print%"),
        ilike(securityLogs.source, "%cups%"), ilike(securityLogs.message, "%printer%"),
        ilike(securityLogs.source, "%spoolsv%"),
      );
    case "_virtual_ot":
      return or(
        ilike(securityLogs.source, "%scada%"), ilike(securityLogs.category, "%ot%"),
        ilike(securityLogs.source, "%ics%"), ilike(securityLogs.category, "%scada%"),
        ilike(securityLogs.source, "%modbus%"), ilike(securityLogs.source, "%profinet%"),
        ilike(securityLogs.category, "%industrial%"),
      );
    case "_virtual_helpdesk":
      return or(
        ilike(securityLogs.source, "%helpdesk%"), ilike(securityLogs.source, "%servicenow%"),
        ilike(securityLogs.source, "%jira%"), ilike(securityLogs.category, "%ticket%"),
        ilike(securityLogs.source, "%zendesk%"), ilike(securityLogs.source, "%freshservice%"),
      );
    case "_virtual_devops":
      return or(
        ilike(securityLogs.source, "%github%"), ilike(securityLogs.source, "%gitlab%"),
        ilike(securityLogs.source, "%jenkins%"), ilike(securityLogs.source, "%cicd%"),
        ilike(securityLogs.category, "%devops%"), ilike(securityLogs.source, "%bitbucket%"),
        ilike(securityLogs.source, "%pipeline%"),
      );
    case "_virtual_chat":
      return or(
        ilike(securityLogs.source, "%slack%"), ilike(securityLogs.source, "%teams%"),
        ilike(securityLogs.source, "%discord%"), ilike(securityLogs.category, "%chat%"),
        ilike(securityLogs.source, "%mattermost%"), ilike(securityLogs.source, "%webex%"),
      );
    case "_virtual_backup":
      return or(
        ilike(securityLogs.source, "%backup%"), ilike(securityLogs.category, "%backup%"),
        ilike(securityLogs.source, "%veeam%"), ilike(securityLogs.source, "%commvault%"),
        ilike(securityLogs.message, "%snapshot%"), ilike(securityLogs.source, "%restore%"),
      );
    case "_virtual_devsecops":
      return or(
        ilike(securityLogs.source, "%github%"), ilike(securityLogs.source, "%gitlab%"),
        ilike(securityLogs.source, "%jenkins%"), ilike(securityLogs.source, "%circleci%"),
        ilike(securityLogs.source, "%azure_devops%"), ilike(securityLogs.source, "%bitbucket%"),
        ilike(securityLogs.category, "%devsecops%"), ilike(securityLogs.category, "%cicd%"),
        ilike(securityLogs.source, "%sonarqube%"), ilike(securityLogs.source, "%snyk%"),
        ilike(securityLogs.message, "%pipeline%"), ilike(securityLogs.message, "%commit%"),
        ilike(securityLogs.source, "%jfrog%"), ilike(securityLogs.source, "%artifactory%"),
      );
    case "_virtual_business":
      return or(
        ilike(securityLogs.source, "%servicenow%"), ilike(securityLogs.source, "%workday%"),
        ilike(securityLogs.source, "%salesforce%"), ilike(securityLogs.source, "%sap%"),
        ilike(securityLogs.source, "%dynamics%"), ilike(securityLogs.source, "%oracle_hrms%"),
        ilike(securityLogs.category, "%itsm%"), ilike(securityLogs.category, "%hrms%"),
      );
    case "_virtual_data_protection":
      return or(
        ilike(securityLogs.source, "%dlp%"), ilike(securityLogs.source, "%varonis%"),
        ilike(securityLogs.source, "%symantec_dlp%"), ilike(securityLogs.source, "%forcepoint%"),
        ilike(securityLogs.source, "%purview%"), ilike(securityLogs.source, "%digital_guardian%"),
        ilike(securityLogs.category, "%dlp%"), ilike(securityLogs.category, "%data_protection%"),
        ilike(securityLogs.message, "%data_loss%"), ilike(securityLogs.message, "%exfiltration%"),
      );
    case "_virtual_deception":
      return or(
        ilike(securityLogs.source, "%honeypot%"), ilike(securityLogs.source, "%honeytoken%"),
        ilike(securityLogs.source, "%attivo%"), ilike(securityLogs.source, "%illusive%"),
        ilike(securityLogs.source, "%canary%"), ilike(securityLogs.category, "%deception%"),
        ilike(securityLogs.message, "%honeypot%"), ilike(securityLogs.message, "%decoy%"),
      );
    case "_virtual_physical":
      return or(
        ilike(securityLogs.source, "%lenel%"), ilike(securityLogs.source, "%genetec%"),
        ilike(securityLogs.source, "%ccure%"), ilike(securityLogs.source, "%badge%"),
        ilike(securityLogs.source, "%pacs%"), ilike(securityLogs.category, "%physical%"),
        ilike(securityLogs.message, "%badge_access%"), ilike(securityLogs.message, "%door_access%"),
      );
    case "_virtual_network":
      return or(
        ilike(securityLogs.source, "%router%"), ilike(securityLogs.source, "%switch%"),
        ilike(securityLogs.source, "%meraki%"), ilike(securityLogs.source, "%catalyst%"),
        ilike(securityLogs.source, "%aruba%"), ilike(securityLogs.category, "%network%"),
        ilike(securityLogs.source, "%extreme%"), ilike(securityLogs.source, "%juniper%"),
        ilike(securityLogs.source, "%cisco_ios%"), ilike(securityLogs.source, "%velocloud%"),
      );
  }
  return undefined;
}
