/**
 * Fake-log pump — POSTs synthetic security events through /api/agents/logs
 * so they flow the same path as a real Bindplane / FluentBit agent.
 *
 * Generates a mix of: SSH auth (success/failure), web requests, firewall
 * accepts/drops, AWS CloudTrail-shaped JSON, Sysmon process creates, and
 * generic noise. Each batch is committed via Postgres COPY, so we can
 * stage tens of thousands of rows fast.
 *
 * Usage:
 *   node tools/pump-fake-logs.mjs [total=10000] [batchSize=500] [baseUrl]
 */

const TOTAL     = parseInt(process.argv[2] ?? "10000", 10);
const BATCH     = parseInt(process.argv[3] ?? "500", 10);
const BASE      = process.argv[4] ?? "http://localhost:5050";
const EMAIL     = process.env.SMOKE_EMAIL    ?? "admin@exsiem.local";
const PASSWORD  = process.env.SMOKE_PASSWORD ?? "TestPassword123!";

const HOSTS  = ["web01", "web02", "db01", "db02", "mail01", "fw01", "bastion", "auth01", "auth02", "api01"];
const USERS  = ["alice", "bob", "charlie", "dave", "eve", "frank", "grace", "heidi", "ivan", "judy"];
const ATTACKER_IPS = ["203.0.113.42", "198.51.100.13", "203.0.113.99", "45.142.212.61", "194.165.16.77"];
const INTERNAL_IPS = Array.from({ length: 20 }, (_, i) => `10.0.${Math.floor(i/5)}.${(i*7)%200+1}`);

function pick(arr) { return arr[Math.floor(Math.random() * arr.length)]; }
function rnd(n)    { return Math.floor(Math.random() * n); }

// 11 realistic shapes — every line returned will parse via one of our
// vendor parsers (we benchmarked these in tools/bench-parsers.mjs).
function genLine() {
  const t  = Math.floor(Date.now() / 1000);
  const ts = new Date().toISOString();
  const i  = rnd(11);
  switch (i) {
    case 0: return `Jun  8 12:00:00 ${pick(HOSTS)} sshd[${rnd(99999)}]: Failed password for ${pick(USERS)} from ${pick(ATTACKER_IPS)} port ${20000 + rnd(40000)} ssh2`;
    case 1: return `Jun  8 12:00:00 ${pick(HOSTS)} sshd[${rnd(99999)}]: Accepted password for ${pick(USERS)} from ${pick(INTERNAL_IPS)} port 22 ssh2`;
    case 2: return `${pick(INTERNAL_IPS)} - ${pick(USERS)} [08/Jun/2026:12:00:00 +0000] "POST /login HTTP/1.1" ${pick([200,401,403,500])} ${rnd(5000)} "https://app.example.com" "Mozilla/5.0"`;
    case 3: return `<134>1 ${ts} ${pick(HOSTS)} sshd ${rnd(99999)} - - User ${pick(USERS)} login from ${pick(INTERNAL_IPS)}`;
    case 4: return JSON.stringify({
      eventVersion: "1.08", eventTime: ts, eventSource: "iam.amazonaws.com",
      eventName: pick(["ConsoleLogin", "CreateUser", "AttachUserPolicy", "AssumeRole"]),
      userIdentity: { userName: pick(USERS), arn: `arn:aws:iam::123456789012:user/${pick(USERS)}` },
      sourceIPAddress: pick(ATTACKER_IPS), recipientAccountId: "123456789012",
      errorCode: Math.random() > 0.85 ? "AccessDenied" : undefined,
    });
    case 5: return `date=2026-06-08 time=12:00:00 devname="fw01" devid="FGT1" srcip=${pick(INTERNAL_IPS)} dstip=${pick(ATTACKER_IPS)} srcport=${20000+rnd(40000)} dstport=${pick([22,80,443,3389])} action=${pick(["accept","deny","drop"])}`;
    case 6: return `CEF:0|PaloAlto|PAN-OS|10.1|threat|wildfire-virus|7|src=${pick(INTERNAL_IPS)} dst=${pick(ATTACKER_IPS)} act=blocked suser=${pick(USERS)} fileHash=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`;
    case 7: return JSON.stringify({
      timestamp: ts, event_type: "alert",
      src_ip: pick(ATTACKER_IPS), dest_ip: pick(INTERNAL_IPS),
      alert: { signature: pick(["ET MALWARE Trojan", "ET POLICY SSH brute force", "ET SCAN suspicious user-agent"]),
               signature_id: 2025000 + rnd(1000), severity: 1 + rnd(3), action: pick(["allowed", "blocked"]) },
    });
    case 8: return `Jun  8 12:00:00 ${pick(HOSTS)} sudo: ${pick(USERS)} : TTY=pts/0 ; PWD=/home/${pick(USERS)} ; USER=root ; COMMAND=${pick(["/bin/ls", "/usr/bin/cat /etc/shadow", "/usr/bin/apt update", "/usr/bin/systemctl restart nginx"])}`;
    case 9: return JSON.stringify({
      published: ts, eventType: pick(["user.session.start", "user.session.end", "user.account.lock", "policy.evaluate_sign_on"]),
      actor: { alternateId: `${pick(USERS)}@example.com` },
      outcome: { result: Math.random() > 0.7 ? "FAILURE" : "SUCCESS", reason: "Denied by policy" },
      client: { ipAddress: pick(ATTACKER_IPS) },
      target: [{ type: "AppInstance", displayName: pick(["Salesforce", "Workday", "Github", "AWS Console"]) }],
    });
    case 10: return `Jun  8 12:00:00 ${pick(HOSTS)} snort[${rnd(9999)}]: [1:${2000000+rnd(2000)}:1] ${pick(["MS-SQL probe attempt", "SCAN nmap TCP", "ET POLICY suspicious user-agent"])} {TCP} ${pick(ATTACKER_IPS)}:${20000+rnd(40000)} -> ${pick(INTERNAL_IPS)}:${pick([22,80,443])}`;
  }
}

async function loginAndGetCookie() {
  const res = await fetch(`${BASE}/api/auth/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email: EMAIL, password: PASSWORD }),
  });
  if (!res.ok) throw new Error(`login failed: HTTP ${res.status}`);
  const cookies = res.headers.getSetCookie?.() ?? [res.headers.get("set-cookie") ?? ""];
  return cookies.map(c => c.split(";")[0]).join("; ");
}

async function main() {
  const cookie = await loginAndGetCookie();
  const t0 = Date.now();
  let sent = 0;
  const batches = Math.ceil(TOTAL / BATCH);
  for (let b = 0; b < batches; b++) {
    const remaining = TOTAL - sent;
    const n = Math.min(BATCH, remaining);
    const lines = Array.from({ length: n }, () => genLine());
    const res = await fetch(`${BASE}/api/agents/logs`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ logs: lines }),
    });
    if (!res.ok) {
      const txt = await res.text();
      console.error(`batch ${b+1}/${batches} failed: HTTP ${res.status} — ${txt.slice(0, 200)}`);
      process.exit(1);
    }
    sent += n;
    if ((b + 1) % 5 === 0 || b === batches - 1) {
      const dt = (Date.now() - t0) / 1000;
      const eps = Math.round(sent / dt);
      process.stderr.write(`  sent ${sent}/${TOTAL}  (${eps} eps)\n`);
    }
  }
  const dt = (Date.now() - t0) / 1000;
  console.log(`\nPumped ${sent} synthetic logs in ${dt.toFixed(1)}s — sustained ${Math.round(sent/dt)} EPS via /api/agents/logs.`);
}

main().catch(e => { console.error("crash:", e.message); process.exit(2); });
