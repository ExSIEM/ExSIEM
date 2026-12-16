/** ExSIEM — release regression test. */
/**
 * Stand-in model answers for the 224 plain-English phrasings of
 * tests/fixtures/nl-corpus.ts, replayed by
 * tests/nl-ai-replayed-model-answers.test.ts.
 *
 * WHAT THESE ARE. Written by hand on 2026-12-13 by the Claude session that built
 * the model-answer checks (server/nlFacts.ts), playing the part of a capable
 * model. They are NOT the output of a live model: no provider key was
 * available, and this repository's tests never call one.
 *
 * HOW THEY WERE WRITTEN. As a good model answers, not as the draft reads: other
 * spellings of the same meaning (`user=jdoe` for `user:jdoe`, `src:` for
 * `ip:`, `last 1d` / `last 60m` / `last 72h` for `last 24h` / `last 1h` /
 * `last 3d`), reordered conditions and OR legs, a `logs` prefix, an extra
 * `| head N`, fewer of an activity's event ids, `stats … | sort | head` for a
 * ranking by a sum. One is a mistake a model makes (an OR of multi-column
 * shortcuts the engine refuses) with the fix the engine's message leads to.
 *
 * WHAT THEY PROVE, AND WHAT NOT. That the checker does not reject correct
 * answers written differently from the draft, and that what runs reads the
 * question right. Their author saw the expected readings, so they are an
 * optimistic upper bound: a real model will also write answers that are
 * wrong, which the other gate (nl-ai-answers-are-checked-against-the-question)
 * and `npx tsx tools/nl-ai-eval.ts` against a real model measure.
 *
 * Writing them found three defects, fixed with them: `logs <family> <filter>`
 * dropped the family; the checker demanded an activity's own OR phrases that
 * happen to be words of the question; and it read `ip:X` (a source-or-
 * destination OR of one address) as a two-item list.
 */
import { mostRecent } from "./nl-corpus";

const ymd = (d: Date): string => d.toISOString().slice(0, 10);
const utcDay = (offset: number): Date => { const n = new Date(); return new Date(Date.UTC(n.getUTCFullYear(), n.getUTCMonth(), n.getUTCDate() + offset)); };
/** Dates the draft spells out for a weekday; a model reads them off the draft. */
const dates = (): Record<string, string> => {
  const tue = mostRecent("tuesday", true);
  return {
    MONDAY: ymd(mostRecent("monday")),
    TUESDAY: ymd(tue),
    YESTERDAY: ymd(utcDay(-1)),
    SATURDAY: ymd(mostRecent("saturday")),
  };
};

/** question → the answer, or [first answer, answer on the correction turn]. */
const ANSWERS: Record<string, string | [string, string]> = {
  "failed logins from 10.0.0.5 yesterday": "auth src:10.0.0.5 message:fail yesterday",
  "who logged into dc01 after hours": "logs auth host:dc01 last 1d",
  "did jsmith log in from a new country this week": "auth user=jsmith this week",
  "show me everything 10.1.2.3 talked to in the last 24 hours": "logs ip:10.1.2.3 last 1d",
  "what happened on srv-web-02 between 2026-12-01 and 2026-12-02": "logs host:srv-web-02 between 2026-12-01 and 2026-12-02",
  "events from host fin-ws-17 in the last hour": "host:fin-ws-17 last 60m",
  "what did 192.168.1.50 do": "ip:192.168.1.50 last 1d | head 500",
  "show me events since 9am": "logs today",
  "were there any account lockouts this morning": "auth message:lock today",
  "failed vpn logins last night": "vpn message:fail last 1d",
  "give me all the logs for user alice.smith from monday": "user=alice.smith after {MONDAY}",
  "rdp logins on last tuesday": "rdp between {TUESDAY} and {TUESDAY}",
  "logins by svc_backup outside business hours": "auth user=svc_backup last 1d",
  "ssh logins as root": "ssh user=root last 1d",
  "sudo commands run by root yesterday": "privileged user:root yesterday",
  "failed logins for admin": "auth message:fail user=admin last 1d",
  "show me last week's critical alerts for jdoe": "alerts severity=critical \"jdoe\" last 7d",
  "logins by country": "auth last 1d | count by source.geo.country_iso_code",
  "events by severity": "logs last 1d | count by level",
  "dns lookups for weird long domains": "dns last 1d | head 200",
  "scheduled tasks created by non-admins": "scheduler last 1d",
  "processes spawned by winword.exe": "\"winword.exe\" last 1d",
  "new user accounts created in the past week": "(eventid:4720 OR message:\"account was created\" OR message:useradd) last 7d",
  "users added to domain admins": "\"domain admins\" (eventid:4728 OR eventid:4732 OR eventid:4756 OR message:\"member was added\") last 1d",
  "who cleared the security event log": "(eventid:1102 OR eventid:104) last 1d",
  "password changes for privileged accounts": "privileged (eventid:4723 OR eventid:4724 OR message:\"password reset\") last 1d",
  "service installs on servers last 3 days": "(eventid:7045 OR eventid:4697) last 3d",
  "show logon type 10 events": "auth logontype:10 last 1d",
  "show powershell with encoded commands": "powershell \"-enc\" last 1d",
  "impossible travel for any user": "blade:anomalies last 1d | where anomalyType contains travel",
  "failed logins except from 10.0.0.5": "auth message:fail NOT ip:10.0.0.5 last 1d",
  "all traffic not from 10.0.0.0/8": "logs NOT net:10.0.0.0/8 last 1d",
  "logins by user jdoe excluding host dc01": "auth user:jdoe NOT host:dc01 last 1d",
  "ssh logins not from china": "ssh NOT country:china last 1d",
  "firewall traffic that was not blocked": "firewall action=allow last 1d",
  "show events where the destination is 8.8.8.8": "dst:8.8.8.8 last 1d",
  "source ip 10.9.9.9 failed logins": "auth message:fail src:10.9.9.9 last 1d",
  "large uploads over 100 MB to external hosts": "logs last 1d | where bytes > 104857600",
  "outbound traffic to russia": "country:russia last 1d",
  "connections from china or north korea": "(message:\"china\" OR message:\"north korea\") last 1d",
  "connections on port 3389 from outside the network": "port:3389 last 1d",
  "apache 500 errors today": "web \"apache\" \"500\" today",
  "show me only warnings from nginx": "web level=warn \"nginx\" last 1d",
  "top 10 users with the most failed logins today": "auth message:fail today | top 10 user",
  "how many failed ssh attempts per source ip in the last 6 hours": "ssh message:fail last 6h | count by sourceIp",
  "show me the noisiest log sources": "logs last 1d | top 10 source",
  "which hosts talk the most": "logs last 1d | top 10 host.name",
  "list unique source ips hitting the vpn": "vpn last 1d | dedup sourceIp",
  "average bytes sent per host": "logs last 1d | stats avg(bytes) as avg_bytes by host.name",
  "count events by hour today": "logs today | timechart span=1h count",
  "how many alerts did we get this month": "alerts this month | count",
  "brute force attacks in the last hour": "bruteforce last 60m",
  "windows 4625 events from yesterday": "winlog eventid:4625 yesterday",
  "events with threat score over 80": "score:>80 last 1d",
  "any mimikatz activity": "\"mimikatz\" last 1d",
  "cve-2024-3400 exploitation attempts": "exploit cve:CVE-2024-3400 last 1d",
  "rdp sessions from 10.20.0.0/16": "rdp net:10.20.0.0/16 last 1d",
  "firewall denies to port 445 this week": "firewall action=deny port:445 this week",
  "lateral movement using psexec": "lateral \"psexec\" last 1d",
  "okta mfa push denied": "okta \"push\" action=deny last 1d",
  "faild ssh logins": "ssh message:fail last 1d",
  "failed loginz from 10.0.0.9": "auth src:10.0.0.9 message:fail last 1d",
  "show me erors from yesterday": "logs level=error yesterday",
  "auth fails from 10.1.1.1 last 30 mins": "auth src:10.1.1.1 message:fail last 30m",
  "fw denies from 10.2.2.2": "firewall action=deny ip:10.2.2.2 last 1d",
  "account locked after failed attempts": "auth message:lock message:fail last 1d",
  "events from 2 hours ago": "logs last 2h",
  "anything since yesterday": "logs after {YESTERDAY}",
  "show failed logins in the last fortnight": "auth message:fail last 2w",
  "show me logins over the weekend": "auth after {SATURDAY}",
  "logins from 10.0.0.1 or 10.0.0.2": "auth (src:10.0.0.1 OR src:10.0.0.2) last 1d",
  "traffic between 10.0.0.5 and 10.0.0.9": "logs ip:10.0.0.5 ip:10.0.0.9 last 1d",
  "traffic on port 22 or 3389": "(port:3389 OR port:22) last 1d",
  "connections to ports 80 and 443": "(port:443 OR port:80) last 1d",
  "everything except port 443": "logs NOT port:443 last 1d",
  "events for users alice or bob": "(user:bob OR user:alice) last 1d",
  "logs where user is not system": "logs user!=system last 1d",
  "command line contains invoke-webrequest": "cmdline:invoke-webrequest last 1d",
  "process lsass.exe accessed": "process:lsass.exe last 1d",
  "show me powershell.exe executions on fin-ws-12": "host:fin-ws-12 process:powershell.exe last 1d",
  "anything weird with svc_backup": "\"svc_backup\" last 1d | head 200",
  "logins from 10.0.0.5 to dc01": "auth host:dc01 src:10.0.0.5 last 1d",
  "usb devices plugged in": "(eventid:6416 OR message:usb) last 1d",
  "access to admin shares": "smb (message:\"admin$\" OR message:\"c$\") last 1d",
  "registry run key changes": "registry regkey:currentversion\\run last 1d",
  "kerberos tgs requests for svc_sql": "kerberos user:svc_sql eventid:4769 last 1d",
  "o365 mailbox forwarding rules": "o365 (message:inboxrule OR message:forward) last 1d",
  "cloudtrail console logins": "aws message:consolelogin last 1d",
  "github repo deletions": "devops message:delet last 1d",
  "show me high severity alerts": "alerts severity=high last 1d",
  "critical and high alerts this week": "alerts severity>=high this week",
  "medium alerts": "alerts severity=medium last 1d",
  "unacknowledged alerts": "alerts status=new last 1d",
  "open alerts": "alerts status!=closed status!=resolved status!=false_positive last 1d",
  "alerts assigned to jdoe": "alerts assignedTo=jdoe last 1d",
  "ransomware alerts in the last 3 days": "alerts \"ransomware\" last 3d",
  "events with severity >= high": "logs level=error last 1d",
  "how many unique users logged in today": "auth today | stats dc(user) as users",
  "failed logins per user per day": "auth message:fail last 1d | timechart span=1d count by user",
  "show the latest 50 events": "logs last 1d | head 50",
  "show 20 failed logins": "auth message:fail last 1d | head 20",
  "oldest events first": "logs last 1d | sort timestamp asc",
  "sort failed logins by time": "auth message:fail last 1d | sort timestamp asc",
  "top source ips by bytes": "logs last 1d | stats sum(bytes) as total by sourceIp | sort total desc | head 10",
  "top 5 destinations for 10.0.0.5": "src:10.0.0.5 last 1d | top 5 destinationIp",
  "which users failed to log in the most": "auth message:fail last 1d | top 10 user",
  "who downloaded the most data": "logs last 1d | stats sum(bytes) as total by user | sort total desc | head 10",
  "timechart of failed logins over the last week": "auth message:fail last 7d | timechart span=1d count",
  "top 10 domains queried": "dns last 1d | top 10 dns.question.name",
  "first seen domains today": "dns today",
  "ssh or rdp logins": "(rdp OR ssh) last 1d",
  "failed ssh or rdp logins from 10.7.7.7": "(ssh OR rdp) message:fail src:10.7.7.7 last 1d",
  "failed or blocked connections": "(blocked OR failed) last 1d",
  "errors or warnings": "(level=warn OR level=error) last 1d",
  "errors or warnings from the last hour": "(level=error OR level=warn) last 60m",
  "dns or web traffic from 10.1.2.3": "(web OR dns) src:10.1.2.3 last 1d",
  "vpn or okta sign-ins today": "(okta OR vpn) today",
  "smb or rdp from 10.6.6.6": "(smb OR rdp) src:10.6.6.6 last 1d",
  "logins from alice or bob": "auth (user=alice OR user=bob) last 1d",
  "failed logins for admin or root": "auth message:fail (user:root OR user:admin) last 1d",
  "activity by jdoe or asmith yesterday": "(user=jdoe OR user=asmith) yesterday",
  "ransomware or brute force alerts": "alerts (\"brute force\" OR \"ransomware\") last 1d",
  "port scans or brute force from 10.9.9.9": "(bruteforce OR scanning) src:10.9.9.9 last 1d",
  "malware on fin-ws-12 or fin-ws-13": "malware (\"fin-ws-13\" OR \"fin-ws-12\") last 1d",
  "logins from 10.0.0.1, 10.0.0.2 or 10.0.0.3": "auth (src:10.0.0.1 OR src:10.0.0.2 OR src:10.0.0.3) last 1d",
  "traffic on ports 22, 23 or 3389": "(port:22 OR port:23 OR port:3389) last 1d",
  "errors from nginx or apache": "level=error (\"apache\" OR \"nginx\") last 1d",
  "alerts with mitre T1110 or T1059": "alerts (mitre:T1059 OR mitre:T1110) last 1d",
  "connections from china or russia": "(country:china OR country:russia) last 1d",
  "critical or high alerts from today": "alerts severity>=high today",
  "has jdoe logged in today": "auth user=jdoe today",
  "who logged into dc01 yesterday": "auth host:dc01 yesterday | head 100",
  "were there any failed ssh logins": "ssh message:fail last 1d",
  "is 8.8.8.8 talking to anything": "logs ip:8.8.8.8 last 1d",
  "what happened on fin-db-07 in the last 2 hours": "host:fin-db-07 last 2h",
  "did anyone use psexec this week": "\"psexec\" this week",
  "how many failed logins today": "auth message:fail today | count",
  "top 5 users with failed logins": "auth message:fail last 1d | top 5 user",
  "number of blocked connections per hour": "blocked last 1d | timechart span=1h count",
  "count of alerts by severity": "alerts last 1d | count by severity",
  "most common destination ports": "logs last 1d | top 10 dest_port",
  "which hosts had the most errors": "level=error last 1d | top 10 host.name",
  "unsuccessful sign-ins from 10.8.8.8": "auth message:fail src:10.8.8.8 last 1d",
  "authentication failures for svc_sql": "auth message:fail user=svc_sql last 1d",
  "rejected connections on port 3389": "blocked port:3389 last 1d",
  "dropped packets from 192.168.1.50": "blocked src:192.168.1.50 last 1d",
  "logon failures on dc01": "auth host:dc01 message:fail last 1d",
  "failed logins in the past 3 days": "auth message:fail last 72h",
  "errors from the last 45 minutes": "level=error last 45m",
  "show me yesterday's firewall denies": "firewall action=deny yesterday",
  "events this week from 10.0.0.8": "src:10.0.0.8 this week",
  "alerts from the past hour": "alerts last 60m",
  "failed logins not from 10.0.0.5 or 10.0.0.6": "auth message:fail src!=10.0.0.5 src!=10.0.0.6 last 1d",
  "web traffic excluding google.com": "web NOT \"google.com\" last 1d",
  "alerts that are not resolved": "alerts status!=resolved last 1d",
  "dns queries not to 8.8.8.8": "dns NOT ip:8.8.8.8 last 1d",
  "open offenses with risk above 70": "offenses status=open riskScore>70 last 1d",
  "alerts about 10.0.0.12": "alerts \"10.0.0.12\" last 1d",
  "alerts mentioning jdoe": "alerts \"jdoe\" last 1d",
  "high severity alerts from the last 6 hours": "alerts severity=high last 6h",
  "alerts with a threat score over 8": "alerts threatScore>8 last 1d",
  "connections to evil-domain.com": "\"evil-domain.com\" last 1d",
  "requests to /wp-admin": "web \"/wp-admin\" last 1d",
  "file hash 44d88612fea8a8f36de82e1278abb02f": "hash:44d88612fea8a8f36de82e1278abb02f last 1d",
  "emails from attacker@evil.com": "email \"attacker@evil.com\" last 1d",
  "http 500 errors on the api": "api \"500\" last 1d",
  "404s from 10.3.3.3": "src:10.3.3.3 \"404\" last 1d",
  "downloads over 500 MB": "logs last 1d | where bytes > 524288000",
  "rundll32 launched by excel.exe": "\"excel.exe\" \"rundll32\" last 1d",
  "certutil downloading files": "\"certutil\" last 1d",
  "s3 bucket deletions": "aws message:delet last 1d",
  "okta mfa failures": "okta message:fail last 1d",
  "everything from 172.16.0.4": "logs src:172.16.0.4 last 1d",
  "kerberos ticket requests for krbtgt": "kerberos \"krbtgt\" last 1d",
  "sudo commands run by root": "privileged user=root last 1d",
  "new services installed on web01": "(eventid:7045 OR eventid:4697) host:web01 last 1d",
  "password resets for jdoe": "(eventid:4724 OR message:\"password reset\") user:jdoe last 1d",
  "lateral movement from 10.4.4.4": "lateral src:10.4.4.4 last 1d",
  "beaconing to 203.0.113.9": "c2 ip:203.0.113.9 last 1d",
  "phishing emails today": "phishing today",
  "crowdstrike or defender detections": "endpoint last 1d",
  "kerberos or ldap errors": "(ldap OR kerberos) level=error last 1d",
  "telnet, ftp or smb from 10.2.2.2": "(telnet OR ftp OR smb) src:10.2.2.2 last 1d",
  "either ssh or vpn logins yesterday": "(vpn OR ssh) yesterday",
  "warnings or errors on web01": "host:web01 (level=error OR level=warn) last 1d",
  "denied or dropped traffic to port 445": "blocked port:445 last 1d",
  "logins by svc_backup or svc_sql": "auth (user=svc_backup OR user=svc_sql) last 1d",
  "sessions for carol or dave": "(user:dave OR user:carol) last 1d",
  "psexec, wmic or winrm usage": "(\"winrm\" OR \"wmic\" OR \"psexec\") last 1d",
  "traffic to 1.1.1.1 or 8.8.4.4": "(dst:1.1.1.1 OR dst:8.8.4.4) last 1d",
  "T1003 or T1021 alerts": "alerts (mitre:T1021 OR mitre:T1003) last 1d",
  "phishing or malware alerts today": "alerts (\"malware\" OR \"phishing\") today",
  "lateral movement or exfiltration from 10.5.5.5": "(exfil OR lateral) src:10.5.5.5 last 1d",
  "logins from germany or france": "auth (country:germany OR country:france) last 1d",
  "processes named mimikatz.exe or procdump.exe": ["(process:mimikatz.exe OR process:procdump.exe) last 1d", "(process_name=mimikatz.exe OR process_name=procdump.exe) last 1d"],
  "errors from db01 or db02": "level=error (\"db02\" OR \"db01\") last 1d",
  "logins except from 10.9.0.1 or 10.9.0.2": "auth src!=10.9.0.1 src!=10.9.0.2 last 1d",
  "errors not mentioning timeout or retry": "level=error NOT \"timeout\" NOT \"retry\" last 1d",
  "alerts that aren't closed": "alerts status!=closed last 1d",
  "offenses that are not false positives": "offenses status!=false_positive last 1d",
  "firewall blocks excluding port 443": "firewall action=block NOT port:443 last 1d",
  "did bob log in yesterday": "auth user=bob yesterday",
  "was admin used on dc02 today": "host:dc02 \"admin\" today",
  "who logged in to web03": "auth host:web03 last 1d | head 100",
  "has anyone run mimikatz this week": "\"mimikatz\" this week",
  "investigating offenses": "offenses status=investigating last 1d",
  "critical offenses with risk over 90": "offenses severity=critical riskScore>90 last 1d",
  "alerts containing powershell": "alerts \"powershell\" last 1d",
  "alerts by status": "alerts last 1d | count by status",
  "offenses by severity": "offenses last 1d | count by severity",
  "unacknowledged critical alerts": "alerts status=new severity=critical last 1d",
  "closed or resolved offenses": "offenses (status=closed OR status=resolved) last 1d",
  "failed logins per user": "auth message:fail last 1d | count by user",
  "top 5 blocked source ips": "blocked last 1d | top 5 sourceIp",
  "dns queries per hour today": "dns today | timechart span=1h count",
  "anything mentioning invoice.pdf": "\"invoice.pdf\" last 1d",
  "events containing jdoe": "\"jdoe\" last 1d",
  "ssh logins to bastion-01 from 203.0.113.7": "ssh host:bastion-01 src:203.0.113.7 last 1d",
  "vpn connections from bob yesterday": "vpn user=bob yesterday",
  "top 10 users by failed logins": "auth message:fail last 1d | top 10 user",
  "top failed logins by user": "auth message:fail last 1d | top 10 user",
  "accounts by successful logins": "auth message:success last 1d | top 10 user",
  "top 10 hosts by blocked connections": "blocked last 1d | top 10 host.name",
  "alerts about jdoe": "alerts \"jdoe\" last 1d",
};

export const REPLAYED_QUESTIONS: readonly string[] = Object.keys(ANSWERS);

/** The stand-in model's answer to `question` on its first turn, or on the correction turn. */
export function replayedAnswer(question: string, correctionTurn = false): string | null {
  const a = ANSWERS[question];
  if (a === undefined) return null;
  const text = Array.isArray(a) ? (correctionTurn ? a[1] : a[0]) : a;
  const d = dates();
  return text.replace(/\{([A-Z]+(?:\+1)?)\}/g, (_, k: string) => d[k] ?? `{${k}}`);
}
