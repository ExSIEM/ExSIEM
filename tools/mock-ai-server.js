import http from 'http';

const responses = {
  plan: JSON.stringify([
    {"action":"list_alerts","params":{"limit":10,"severity":"critical"}},
    {"action":"get_blade_anomalies","params":{"limit":10}},
    {"action":"get_offense_details","params":{"limit":5}},
    {"action":"get_mitre_coverage","params":{}}
  ]),

  synthesis_ransomware: `## Ransomware Attack Investigation

**Threat Assessment: CRITICAL**

### Systems Affected
- **192.0.2.200** — Primary target; shadow copies deleted, ransomware binary \`vssadmin.exe\` executed
- **192.0.2.45** — Lateral movement pivot; credential dumping via \`/etc/shadow\`
- **192.0.2.100** — C2 callback detected; DNS tunneling to \`malicious-c2.com\`

### MITRE ATT&CK Techniques Observed
| Technique | ID | Description |
|---|---|---|
| Shadow Copy Deletion | T1490 | \`vssadmin delete shadows /all\` |
| Credential Dumping | T1003 | \`cat /etc/shadow\` |
| Data Encrypted for Impact | T1486 | File encryption across shares |
| Command & Control | T1071.004 | DNS tunneling |

### IOCs Identified
- **IP:** 192.0.2.45 (brute force source), 192.0.2.100 (C2)
- **Domain:** malicious-c2.com
- **Hash:** Ransomware payload detected via behavioral pattern

### Recommended Response
1. Isolate 192.0.2.200 immediately from network
2. Block 192.0.2.45 and malicious-c2.com at perimeter firewall
3. Restore from backup taken before 2026-04-19T14:00Z
4. Force password reset for all accounts on affected systems
5. Enable enhanced monitoring on remaining hosts`,

  synthesis_generic: `## Security Investigation Summary

**Overall Risk: HIGH**

### Key Findings
- **10 BLADE anomalies** detected including critical credential access events
- **3 active offenses** across SSH brute force, ransomware, and insider threat scenarios
- **9 UEBA profiles** flagged with elevated risk scores (max: 97/100 for k.harris)

### Top Threats
1. **SSH Brute Force** — 192.0.2.45 attempted 47 logins against root; now blocked
2. **Ransomware Activity** — Shadow copy deletion + encryption behavior on 192.0.2.200
3. **Insider Threat** — k.harris exfiltrated 2.3GB to external storage outside business hours

### MITRE Coverage Active
- T1110 (Brute Force), T1003 (Credential Dumping), T1490 (Inhibit System Recovery)
- T1048 (Exfiltration over Alt Protocol), T1071 (App Layer Protocol)

### Recommended Actions
- Escalate ransomware offense to IR team immediately
- Review k.harris account permissions and disable pending investigation
- Update firewall rules to block source IPs from BLADE alerts`,
};

function getResponseContent(messages) {
  const userMsg = messages.findLast(m => m.role === 'user')?.content || '';
  const sysMsg = messages.find(m => m.role === 'system')?.content || '';

  if (sysMsg.includes('JSON array') || sysMsg.includes('plan') || sysMsg.includes('actions')) {
    return responses.plan;
  }
  if (userMsg.toLowerCase().includes('ransom')) {
    return responses.synthesis_ransomware;
  }
  return responses.synthesis_generic;
}

const PORT = parseInt(process.env.MOCK_AI_PORT || '11435', 10);

const server = http.createServer((req, res) => {
  let body = '';
  req.on('data', chunk => body += chunk);
  req.on('end', () => {
    const url = req.url;

    if (url === '/v1/models' || url === '/models') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ object: 'list', data: [{ id: 'gpt-4o', object: 'model' }] }));
      return;
    }

    if (url === '/v1/chat/completions' || url === '/chat/completions') {
      try {
        const payload = JSON.parse(body);
        const content = getResponseContent(payload.messages || []);
        const response = {
          id: 'chatcmpl-mock-' + Date.now(),
          object: 'chat.completion',
          created: Math.floor(Date.now() / 1000),
          model: payload.model || 'gpt-4o',
          choices: [{ index: 0, message: { role: 'assistant', content }, finish_reason: 'stop' }],
          usage: { prompt_tokens: 500, completion_tokens: 300, total_tokens: 800 }
        };
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(response));
      } catch (e) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: { message: e.message } }));
      }
      return;
    }

    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: { message: 'Not found: ' + url } }));
  });
});

server.listen(PORT, '127.0.0.1', () => {
  console.log(`ExSIEM Mock AI server listening on http://127.0.0.1:${PORT}`);
});
