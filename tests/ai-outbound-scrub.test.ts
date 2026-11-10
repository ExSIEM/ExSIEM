/** ExSIEM — release regression test. */
/**
 * Credentials in the evidence do not leave for a model somebody else runs.
 *
 * Every AI feature builds its prompt from logs, and logs carry other people's
 * secrets: a password on a command line, a bearer token in a proxy log, an
 * access key in a CloudTrail record. Nothing removed them before the prompt
 * went to a cloud provider (deferred as D-14 in the September 2026 review).
 *
 * Four things are checked:
 *   1. the scrubber replaces what is a secret by definition and leaves the
 *      evidence an investigation is about;
 *   2. everything the product's own DLP detector flags in an AI chat is
 *      something this would not send;
 *   3. the destination rule: local endpoints are left alone, everything else
 *      is scrubbed, and a typo in the setting does not switch it off;
 *   4. the wiring, by doing it — a prompt sent through the real provider code
 *      to a listening endpoint arrives scrubbed — and by reading the source:
 *      every file in server/ that sends a prompt goes through the scrubber.
 *
 * Run: npx tsx tests/ai-outbound-scrub.test.ts   (part 4's live half needs DATABASE_URL)
 */
import fs from "fs";
import http from "http";
import path from "path";
import { fileURLToPath } from "url";
import { scrubSecrets, isLocalModelEndpoint, shouldScrubFor, outboundScrubMode, scrubMessagesFor, scrubPromptFor } from "../server/lib/aiOutboundScrub";
import { scanForSensitiveData } from "../server/aiContentDlp";
import { requireLiveDb } from "./_require-live-db";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0;
const failures: string[] = [];
function check(name: string, ok: boolean, detail = "") {
  if (ok) { passed++; console.log(`  ✓ ${name}`); }
  else { failures.push(name); console.log(`  ✗ ${name}${detail ? `\n      ${detail}` : ""}`); }
}

// Built at run time so no credential-shaped literal sits in the repository for
// a secret scanner to trip on.
const AWS = "AKIA" + "IOSFODNN7" + "EXAMPLE";
const GH = "ghp_" + "a1B2c3D4e5F6g7H8i9J0".repeat(2);
const SLACK = "xoxb-" + "123456789012-abcdefABCDEF";
const JWT = "eyJ" + "hbGciOiJIUzI1NiJ9" + ".eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0" + ".dozjgNryP4J3jVmNHl0w5N";
const PEM = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAxyz\nabc/def+ghi=\n-----END RSA PRIVATE KEY-----";
const CARD = "4111 1111 1111 1111";
const SSN = "219-09-9999";

console.log("\n── what is replaced ──");
{
  const cases: [string, string, string][] = [
    ["an AWS access key in a CloudTrail record", `{"accessKeyId":"${AWS}","eventName":"GetObject"}`, AWS],
    ["a GitHub token on a command line", `git clone https://${GH}@github.com/acme/app.git`, GH],
    ["a Slack token", `SLACK_BOT=${SLACK} ./notify`, SLACK],
    ["a JWT in a proxy log", `GET /api/me HTTP/1.1 cookie: session=${JWT}`, JWT],
    ["a private key block, whole", `wrote key:\n${PEM}\ndone`, "MIIEowIBAAKCAQEAxyz"],
    ["a password on a command line", `sshpass -p x; mysql --user=root --password=Sup3rS3cret! -h db01`, "Sup3rS3cret!"],
    ["a password in a JSON event", `{"user":"alice","password":"hunter2hunter2","src":"10.0.0.5"}`, "hunter2hunter2"],
    ["an API key in a query string", `GET /v1/items?api_key=9f8e7d6c5b4a3210ffee&limit=5`, "9f8e7d6c5b4a3210ffee"],
    ["a bearer token in a header", `Authorization: Bearer abcDEF123456.tokenvalue-xyz`, "abcDEF123456.tokenvalue-xyz"],
    ["basic credentials in a header", `authorization=Basic dXNlcjpwYXNzd29yZA==`, "dXNlcjpwYXNzd29yZA=="],
    ["a password inside a connection URL", `connecting to postgres://app:Pr0dPassw0rd@db.internal:5432/core`, "Pr0dPassw0rd"],
    ["a client secret", `client_secret: "8Q~abcdefghijklmnop.qrstuvwxyz"`, "8Q~abcdefghijklmnop.qrstuvwxyz"],
    ["a payment card number", `charge failed for card ${CARD} exp 12/29`, CARD],
    ["a US social security number", `applicant ssn ${SSN} verified`, SSN],
  ];
  for (const [name, text, secret] of cases) {
    const r = scrubSecrets(text);
    check(`${name}`, !r.text.includes(secret) && r.text.includes("[REDACTED:") && Object.keys(r.replaced).length > 0, r.text.slice(0, 160));
  }
  const kept = scrubSecrets(`connecting to postgres://app:Pr0dPassw0rd@db.internal:5432/core`).text;
  check("…and the user, host and database around a URL password stay", kept.includes("postgres://app:") && kept.includes("@db.internal:5432/core"), kept);
  const once = scrubSecrets(`password=abc123def456 token ${AWS}`);
  check("scrubbing twice changes nothing more", scrubSecrets(once.text).text === once.text && Object.keys(scrubSecrets(once.text).replaced).length === 0, scrubSecrets(once.text).text);
  check("each replacement says what kind it was", once.text.includes("[REDACTED:credential]") && once.text.includes("[REDACTED:aws_access_key]"));
}

console.log("\n── what is left, because an investigation is about it ──");
{
  const evidence = [
    `Failed password for invalid user admin from 203.0.113.7 port 52144 ssh2`,
    `{"eventName":"GetSecretValue","requestParameters":{"secretId":"prod/db/master"},"sourceIPAddress":"198.51.100.4","userIdentity":{"userName":"svc-deploy"}}`,
    `4625 An account failed to log on. Account Name: jsmith Workstation Name: WS-0142 Source Network Address: 10.20.30.40`,
    `password_changed=true password_policy=strict token_type=Bearer expires_in=3600 access_key_id_status=Active`,
    `powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA`,
    `order 1234567890123456 shipped; build 000-00-0000; ticket 4111111111111112`,
    `user=alice@example.com src=10.0.0.5 dst=172.16.4.9 url=https://intranet.example.com/login?next=/home`,
    `password=******** api_key=<redacted> secret=\${VAULT_SECRET} token=null`,
  ];
  for (const line of evidence) {
    const r = scrubSecrets(line);
    check(`untouched: ${line.slice(0, 70)}…`, r.text === line, r.text);
  }
}

console.log("\n── everything the product's own detector flags, this would not send ──");
{
  const samples = [AWS, "sk-ant-api03-" + "A".repeat(40), "sk-" + "b".repeat(40), GH, "AIza" + "c".repeat(35), SLACK, PEM, JWT,
    "mongodb://root:rootpw99@mongo.internal/admin", CARD, SSN];
  const SCRUBBABLE = new Set(["aws_access_key", "anthropic_key", "openai_key", "github_token", "google_api_key", "slack_token", "private_key", "jwt", "connection_string", "credit_card", "ssn"]);
  const text = samples.join("\n");
  const before = scanForSensitiveData(text).map((f) => f.kind).filter((k) => SCRUBBABLE.has(k));
  const after = scanForSensitiveData(scrubSecrets(text).text).map((f) => f.kind).filter((k) => SCRUBBABLE.has(k));
  check(`the detector sees all ${SCRUBBABLE.size} kinds in the sample`, new Set(before).size === SCRUBBABLE.size, before.join(","));
  check("…and none of them after scrubbing", after.length === 0, after.join(","));
}

console.log("\n── where it applies ──");
{
  for (const e of ["http://localhost:11434", "http://127.0.0.1:8000/v1", "http://10.1.2.3:11434/api/chat", "http://192.168.1.50:8080", "http://[::1]:11434", "172.16.0.9:11434"]) {
    check(`local, left alone by default: ${e}`, isLocalModelEndpoint(e) && !shouldScrubFor(e, {}));
  }
  for (const e of [null, undefined, "", "https://api.openai.com/v1", "https://api.anthropic.com", "https://generativelanguage.googleapis.com/v1beta", "https://llm.corp.example.com/v1", "http://169.254.169.254.nip.io/v1", "https://8.8.8.8/v1", "not a url"]) {
    check(`not local, scrubbed by default: ${JSON.stringify(e)}`, !isLocalModelEndpoint(e) && shouldScrubFor(e, {}));
  }
  check("AI_OUTBOUND_SCRUB=all scrubs local endpoints too", shouldScrubFor("http://localhost:11434", { AI_OUTBOUND_SCRUB: "all" }));
  check("AI_OUTBOUND_SCRUB=off sends prompts as built", !shouldScrubFor("https://api.openai.com/v1", { AI_OUTBOUND_SCRUB: "off" }));
  check("a typo in the setting does not switch the protection off",
    outboundScrubMode({ AI_OUTBOUND_SCRUB: "of" }) === "remote" && outboundScrubMode({ AI_OUTBOUND_SCRUB: "false" }) === "remote" && outboundScrubMode({}) === "remote");
  const msgs = [{ role: "system", content: "You are an analyst." }, { role: "user", content: `evidence: password=Sup3rS3cret! from 10.0.0.5` }];
  const out = scrubMessagesFor("https://api.openai.com/v1", msgs);
  check("a message array is scrubbed per message, roles kept, the caller's array untouched",
    out[1].content.includes("[REDACTED:credential]") && out[1].content.includes("10.0.0.5") && out[1].role === "user" && msgs[1].content.includes("Sup3rS3cret!"));
  check("a prompt for a local endpoint is returned as built", scrubPromptFor("http://127.0.0.1:11434", "password=Sup3rS3cret!") === "password=Sup3rS3cret!");
}

console.log("\n── every sender in server/ goes through it ──");
{
  // A file that hands a prompt to a provider: an SDK create() call, or a fetch
  // to a chat/generate endpoint. Each either imports the scrubber or is listed
  // here with why its payload holds no evidence.
  const NO_EVIDENCE: Record<string, string> = {
    "server/routes/aiModels.ts": "the model Test button — a fixed probe string, no log content",
    "server/localAiDiscovery.ts": "endpoint discovery — a fixed probe, no log content",
  };
  const SENDS = /\.messages\.create\(|\.chat\.completions\.create\(|:generateContent|\/api\/generate`|\/chat\/completions`|\/v1\/messages"/;
  const senders: string[] = [];
  const walk = (dir: string) => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const p = path.join(dir, e.name);
      if (e.isDirectory()) walk(p);
      else if (e.name.endsWith(".ts")) {
        // Strip comments: a sender is code that sends, not prose that mentions an endpoint.
        const code = fs.readFileSync(p, "utf8").replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
        if (SENDS.test(code)) senders.push(path.relative(ROOT, p).split(path.sep).join("/"));
      }
    }
  };
  walk(path.join(ROOT, "server"));
  check(`the scan finds the senders (${senders.length})`, senders.length >= 5 && senders.includes("server/aiModelProvider.ts") && senders.includes("server/aiService.ts"), senders.join(", "));
  const unscrubbed = senders.filter((f) => !(f in NO_EVIDENCE) && !/from "\.\.?\/(lib\/)?aiOutboundScrub"/.test(fs.readFileSync(path.join(ROOT, f), "utf8")));
  check("each one imports the scrubber, or is listed with the reason it carries no evidence", unscrubbed.length === 0,
    `sends a prompt without scrubbing: ${unscrubbed.join(", ")}`);
  const stale = Object.keys(NO_EVIDENCE).filter((f) => !senders.includes(f));
  check("the exemption list names only files that still send", stale.length === 0, stale.join(", "));
  // Importing is not calling: in each sender the scrub call sits before the send.
  for (const f of senders.filter((x) => !(x in NO_EVIDENCE))) {
    const code = fs.readFileSync(path.join(ROOT, f), "utf8");
    check(`${f} calls the scrubber`, /scrub(Messages|Prompt)For\(/.test(code.replace(/^import .*$/gm, "")));
  }
}

console.log("\n── the wiring, by sending a prompt ──");
if (requireLiveDb("the provider wiring (the provider module opens the database on import)")) {
  const seen: string[] = [];
  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => { body += c; });
    req.on("end", () => {
      seen.push(body);
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify({ id: "x", object: "chat.completion", choices: [{ index: 0, message: { role: "assistant", content: "[]" }, finish_reason: "stop" }], usage: { prompt_tokens: 1, completion_tokens: 1, total_tokens: 2 } }));
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  const port = (server.address() as any).port;
  const endpoint = `http://127.0.0.1:${port}/v1`;
  const model: any = { id: "probe", name: "probe-model", displayName: "probe", modelType: "ollama", endpoint, apiKey: null, maxTokens: 64, temperature: 0, isEnabled: true, headers: null };
  const evidence = `sshd: user=root password=Sup3rS3cret! key ${AWS} from 10.0.0.5`;
  const saved = process.env.AI_OUTBOUND_SCRUB;
  try {
    const { aiModelProvider } = await import("../server/aiModelProvider");
    const { callAIForAnalysis } = await import("../server/aiService");

    delete process.env.AI_OUTBOUND_SCRUB;
    await aiModelProvider.chatWithModel(model, [{ role: "user", content: evidence }]);
    check("default: a local endpoint receives the prompt as built", seen.length === 1 && seen[0].includes("Sup3rS3cret!") && seen[0].includes(AWS), seen[0]?.slice(0, 200));

    process.env.AI_OUTBOUND_SCRUB = "all";
    await aiModelProvider.chatWithModel(model, [{ role: "user", content: evidence }]);
    check("scrubbing on: chatWithModel sends no password and no key", seen.length === 2 && !seen[1].includes("Sup3rS3cret!") && !seen[1].includes(AWS) && seen[1].includes("REDACTED:credential") && seen[1].includes("10.0.0.5"), seen[1]?.slice(0, 300));

    await callAIForAnalysis({ name: "probe-model", modelType: "ollama", endpoint, timeoutMs: 10_000 } as any, evidence);
    check("scrubbing on: callAIForAnalysis sends no password and no key", seen.length === 3 && !seen[2].includes("Sup3rS3cret!") && !seen[2].includes(AWS) && seen[2].includes("10.0.0.5"), seen[2]?.slice(0, 300));

    process.env.AI_OUTBOUND_SCRUB = "off";
    await callAIForAnalysis({ name: "probe-model", modelType: "ollama", endpoint, timeoutMs: 10_000 } as any, evidence);
    check("scrubbing off: the prompt is sent as built", seen.length === 4 && seen[3].includes("Sup3rS3cret!"));
  } finally {
    if (saved === undefined) delete process.env.AI_OUTBOUND_SCRUB; else process.env.AI_OUTBOUND_SCRUB = saved;
    server.close();
  }
}

console.log(`\n${"─".repeat(60)}`);
if (failures.length === 0) { console.log(`✓ ai outbound scrub: ${passed} assertions passed`); process.exit(0); }
console.log(`✗ ${failures.length} failed: ${failures.join("; ")}`);
process.exit(1);
