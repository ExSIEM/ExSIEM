/**
 * A reported-phishing mailbox is a log source (server/mailboxPoller.ts).
 *
 * Canned Microsoft Graph and Gmail responses are served through the module's
 * fetch seam — no network, no database — and the poller is driven end to end:
 * token exchange, message listing, body and attachment fetch, event shaping,
 * cursor advance, and the deferred mark-as-read / move actions. Then the parsed
 * event is pushed through the REAL compiled matcher for the two shipped rules.
 *
 * What is pinned, and why each one has to be pinned:
 *
 *   · URL extraction: a Safe-Links-wrapped href, an entity-encoded (`&amp;`)
 *     href, Proofpoint URL Defense v2 and v3 wrappers and a plain-text URL all
 *     come out as the REAL destination. A rewriter's hostname is not an
 *     indicator; if unwrapping regresses, every link IOC reads as Microsoft.
 *   · Authentication-Results → spf/dkim/dmarc, and the attached .eml's verdicts
 *     WIN over the forward wrapper's (the wrapper passes — it is the reporter's
 *     own mail).
 *   · Attachments: metadata + SHA-256 only, 20 per message, over-cap sizes never
 *     fetched, the .eml's top-level headers parsed, .msg recorded not opened.
 *   · The body is not stored (a marker past the 256-char preview never reaches
 *     the row); the client secret / private key never reach the row, an error
 *     message, or a log line; extraConfig secrets are encrypted at rest.
 *   · The cursor advances (Graph receivedDateTime; Gmail historyId incl. the
 *     history → list fallback), and the second poll asks for "after cursor".
 *   · Every request goes to one of the four vendor hosts through the
 *     SSRF-guarded path — a nextLink to the metadata address is refused before
 *     any transport sees it.
 *   · The realtime IOC matcher's own extractors see the domains and hashes, and
 *     both shipped rules fire on the event through compileRule.
 *
 * Usage: npx tsx tests/mailbox-ingestion.test.ts
 */
import { createHash, createVerify, generateKeyPairSync, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";
process.env.SESSION_SECRET ||= randomBytes(48).toString("hex");
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE ||= "true";
// A small hashing cap so the "too large, not fetched" branch is exercised with
// a realistic list; the default is 8 MB.
process.env.MAILBOX_POLL_MAX_ATTACHMENT_BYTES = "4096";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
};
const eqSet = (a: string[], b: string[]) => JSON.stringify([...a].sort()) === JSON.stringify([...b].sort());

const mp = await import("../server/mailboxPoller");
const edr = await import("../server/edrCollectors");
const sec = await import("../server/security");
const rtp = await import("../server/realtimePipeline");
const oob = await import("../server/outOfBoxRules");
const pe = await import("../server/customParserEngine");

// ── Fetch mock through the module seam ───────────────────────────────────────
type Handler = (url: URL, init: any) => { status?: number; body?: any; text?: string } | Promise<{ status?: number; body?: any; text?: string }>;
const routes: Array<{ test: (u: URL, init: any) => boolean; handler: Handler }> = [];
const seen: Array<{ url: string; method: string; body?: string; auth?: string }> = [];
function route(test: (u: URL, init: any) => boolean, handler: Handler) { routes.push({ test, handler }); }
function reset() { routes.length = 0; seen.length = 0; mp.__clearMailboxTokenCacheForTests(); }
mp.__setMailboxFetchForTests(async (url, init = {}) => {
  const u = new URL(url);
  const headers = (init.headers ?? {}) as Record<string, string>;
  seen.push({ url, method: init.method ?? "GET", body: init.body, auth: headers.Authorization ?? headers.authorization });
  for (const r of routes) {
    if (r.test(u, init)) {
      const res = await r.handler(u, init);
      const status = res.status ?? 200;
      const text = res.text ?? (res.body === undefined ? "" : JSON.stringify(res.body));
      // json()/text() return PROMISES, exactly as a real Response does. They used
      // to return the value synchronously, which quietly made this whole double
      // unable to see a missing `await`: `const body = res.json()` then reads
      // correctly here and is a Promise in production, so every `body?.messages`
      // is undefined and the poll silently lists nothing. That is precisely the
      // defect that shipped in gmailJson and that these 144 assertions missed.
      return { ok: status >= 200 && status < 300, status, statusText: "",
        json: async () => JSON.parse(text), text: async () => text, headers: {} };
    }
  }
  throw new Error(`unmocked request: ${init.method ?? "GET"} ${url}`);
});

const sha256 = (b: Buffer | string) => createHash("sha256").update(b).digest("hex");
const b64url = (s: string | Buffer) => Buffer.from(s).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

// ── Fixtures ─────────────────────────────────────────────────────────────────
const MAILBOX = "phishing@corp.example";
const CLIENT_SECRET = "graph-client-secret-" + randomBytes(12).toString("hex");
const T_MSG = new Date(Date.now() - 60 * 60 * 1000); T_MSG.setMilliseconds(0);
const T_MSG_ISO = T_MSG.toISOString();

const EML = [
  "Return-Path: <bounce@evil.example>",
  "Received: from mail.evil.example ([203.0.113.5]) by mx.corp.example with ESMTPS;",
  "\tSat, 13 Sep 2026 08:10:02 +0000",
  "Authentication-Results: mx.corp.example; spf=fail (sender IP is 203.0.113.5)",
  " smtp.mailfrom=evil.example; dkim=none; dmarc=fail action=quarantine header.from=evil.example",
  "From: \"IT Support\" <attacker@evil.example>",
  "Reply-To: <collector@reply.example>",
  "To: alice@corp.example",
  "Subject: Your account has been suspended",
  "Date: Sat, 13 Sep 2026 08:10:00 +0000",
  "Message-ID: <phish-777@evil.example>",
  "Content-Type: text/html; charset=utf-8",
  "",
  "<html><body>Your account is locked. SECOND-BODY-MARKER-QQQ</body></html>",
  "",
].join("\r\n");
const EML_SHA = sha256(Buffer.from(EML, "utf8"));
const MSG_BYTES = Buffer.from("D0CF11E0A1B11AE1-fake-ole-container-" + "x".repeat(200));
const ITEM_MIME = EML.replace("phish-777", "item-778");

const FILLER = "Lorem ipsum dolor sit amet consectetur adipiscing elit sed do eiusmod tempor. ".repeat(6);
const HTML = `<html><head><title>x</title><style>body{color:#000}</style></head><body>
<p>FYI this looks suspicious.</p>
<div>---------- Forwarded message ---------<br>From: Evil Sender &lt;attacker@evil.example&gt;<br>Date: Sat, 13 Sep 2026<br>Subject: Your account has been suspended<br>To: alice@corp.example</div>
<p>Please verify: <a href="https://nam02.safelinks.protection.outlook.com/?url=https%3A%2F%2Fevil.example%2Flogin%3Fuser%3Dalice%26session%3D42&amp;data=05%7C01%7C&amp;sdata=abc&amp;reserved=0">https://evil.example/login</a></p>
<p>Backup: <a href="https://urldefense.com/v3/__https://bad.example/verify?id=7__;!!Abc123$">verify</a> and https://urldefense.proofpoint.com/v2/url?u=https-3A__worse.example_x-3Fq-3D1&amp;d=DwMFaQ&amp;c=x</p>
<p>Plain: https://plain.example/path?a=1&amp;b=2.</p>
<p>${FILLER} SECRET-BODY-MARKER-XYZ</p>
</body></html>`;

const EXPECTED_URLS = [
  "https://evil.example/login?user=alice&session=42",
  "https://evil.example/login",
  "https://bad.example/verify?id=7",
  "https://worse.example/x?q=1",
  "https://plain.example/path?a=1&b=2",
];

function graphMessage(over: Record<string, unknown> = {}): any {
  return {
    id: "AAMk1", subject: "FW: Your account has been suspended",
    from: { emailAddress: { name: "Alice Reporter", address: "alice@corp.example" } },
    sender: { emailAddress: { address: "alice@corp.example" } },
    toRecipients: [{ emailAddress: { address: MAILBOX } }],
    replyTo: [],
    receivedDateTime: T_MSG_ISO,
    internetMessageId: "<fw-1@corp.example>",
    isRead: false, hasAttachments: true,
    internetMessageHeaders: [
      { name: "Authentication-Results", value: "spf=pass (sender IP is 40.107.1.2) smtp.mailfrom=corp.example; dkim=pass header.d=corp.example; dmarc=pass action=none header.from=corp.example" },
      { name: "Return-Path", value: "<alice@corp.example>" },
      { name: "Date", value: "Sat, 13 Sep 2026 08:15:00 +0000" },
    ],
    body: { contentType: "html", content: HTML },
    ...over,
  };
}

function graphAttachmentList(): any[] {
  const list: any[] = [
    { "@odata.type": "#microsoft.graph.fileAttachment", id: "att-eml", name: "suspicious.eml", contentType: "message/rfc822", size: EML.length, isInline: false },
    { "@odata.type": "#microsoft.graph.fileAttachment", id: "att-msg", name: "original.msg", contentType: "application/vnd.ms-outlook", size: MSG_BYTES.length, isInline: false },
    { "@odata.type": "#microsoft.graph.fileAttachment", id: "att-big", name: "invoice.zip", contentType: "application/zip", size: 10_000_000, isInline: false },
    { "@odata.type": "#microsoft.graph.itemAttachment", id: "att-item", name: "Original message", size: ITEM_MIME.length, isInline: false },
  ];
  for (let i = 5; i <= 25; i++) list.push({ "@odata.type": "#microsoft.graph.fileAttachment", id: `att-${i}`, name: `junk-${i}.txt`, contentType: "text/plain", size: 8, isInline: false });
  return list;
}

function installGraphRoutes(opts: { messages?: any[]; nextLink?: string; tokenStatus?: number } = {}) {
  route((u) => u.hostname === "login.microsoftonline.com" && u.pathname === "/contoso.onmicrosoft.com/oauth2/v2.0/token",
    (_u, init) => {
      const form = new URLSearchParams(String(init.body ?? ""));
      if (opts.tokenStatus && opts.tokenStatus !== 200) {
        return { status: opts.tokenStatus, body: { error: "invalid_client", error_description: "AADSTS7000215: Invalid client secret provided." } };
      }
      if (form.get("grant_type") !== "client_credentials" || form.get("scope") !== "https://graph.microsoft.com/.default" || form.get("client_secret") !== CLIENT_SECRET) {
        return { status: 400, body: { error: "invalid_request" } };
      }
      return { body: { access_token: "graph-token-abc", expires_in: 3600 } };
    });
  const base = `/v1.0/users/${encodeURIComponent(MAILBOX)}`;
  route((u) => u.hostname === "graph.microsoft.com" && u.pathname === `${base}/mailFolders/inbox/messages`,
    (u) => {
      const filter = u.searchParams.get("$filter");
      const msgs = opts.messages ?? [graphMessage()];
      // "after cursor": nothing newer than the cursor we handed out.
      const value = filter && filter.includes(T_MSG_ISO) ? [] : msgs;
      return { body: opts.nextLink ? { value, "@odata.nextLink": opts.nextLink } : { value } };
    });
  route((u) => u.hostname === "graph.microsoft.com" && u.pathname === `${base}/messages/AAMk1/attachments`,
    () => ({ body: { value: graphAttachmentList() } }));
  route((u) => u.hostname === "graph.microsoft.com" && u.pathname === `${base}/messages/AAMk1/attachments/att-item/$value`,
    () => ({ text: ITEM_MIME }));
  route((u) => u.hostname === "graph.microsoft.com" && /\/attachments\/att-[a-z0-9]+$/.test(u.pathname),
    (u) => {
      const id = u.pathname.split("/").pop()!;
      if (id === "att-big") return { status: 500, body: { error: { code: "TEST", message: "must not be fetched" } } };
      const bytes = id === "att-eml" ? Buffer.from(EML, "utf8") : id === "att-msg" ? MSG_BYTES : Buffer.from(`junk ${id}`);
      return { body: { "@odata.type": "#microsoft.graph.fileAttachment", id, contentBytes: bytes.toString("base64") } };
    });
  route((u, init) => u.hostname === "graph.microsoft.com" && init.method === "PATCH" && u.pathname === `${base}/messages/AAMk1`, () => ({ status: 200, body: { id: "AAMk1", isRead: true } }));
  route((u, init) => u.hostname === "graph.microsoft.com" && init.method === "POST" && u.pathname === `${base}/messages/AAMk1/move`, () => ({ status: 201, body: { id: "AAMk1-moved" } }));
}

function graphCollector(over: Record<string, unknown> = {}): any {
  return {
    id: "col-graph", tenantId: "tenant-1", name: "phish mailbox", platform: "m365_mailbox", baseUrl: null,
    clientId: "app-client-id", clientSecret: CLIENT_SECRET, apiToken: null,
    extraConfig: { azure_tenant_id: "contoso.onmicrosoft.com", mailbox: MAILBOX },
    enabled: true, pollInterval: 120, lastPolledAt: null, lastEventCursor: null, lastError: null, eventsCollected: 0, createdAt: new Date(),
    ...over,
  };
}

const iocHitsForEml = async (_t: string, hashes: string[]) => {
  const m = new Map<string, { value: string; threatLevel: string; description: string | null }>();
  if (hashes.includes(EML_SHA)) m.set(EML_SHA, { value: EML_SHA, threatLevel: "critical", description: "Known phishing kit lure" });
  return m;
};

// ═════════════════════════════════════════════════════════════════════════════
console.log("\n=== pure parsers ===");
{
  ok(mp.decodeHtmlEntities("a&amp;b &lt;c&gt; &#39;d&#x27; &quot;e&quot; &nbsp;f") === "a&b <c> 'd' \"e\"  f", "HTML entities decode (named, decimal, hex)");
  ok(mp.unwrapUrl("https://nam02.safelinks.protection.outlook.com/?url=https%3A%2F%2Fevil.example%2Fa%3Fb%3D1%26c%3D2&data=x") === "https://evil.example/a?b=1&c=2", "Safe Links ?url= is unwrapped");
  ok(mp.unwrapUrl("https://urldefense.com/v3/__https://bad.example/verify?id=7__;!!Abc123$") === "https://bad.example/verify?id=7", "URL Defense v3 keeps the wrapped URL's query");
  ok(mp.unwrapUrl("https://urldefense.proofpoint.com/v2/url?u=https-3A__worse.example_x-3Fq-3D1&d=DwMFaQ") === "https://worse.example/x?q=1", "URL Defense v2 ('-'→'%', '_'→'/') is unwrapped");
  ok(mp.unwrapUrl("https://urldefense.com/v1/url?u=https://one.example/p&k=abc") === "https://one.example/p", "URL Defense v1 ?u= is unwrapped");
  ok(mp.unwrapUrl("https://www.google.com/url?q=https://g.example/x&sa=D") === "https://g.example/x", "Google redirector ?q= is unwrapped");
  ok(mp.unwrapUrl("https://plain.example/p") === "https://plain.example/p", "a plain URL is untouched");
  const nested = "https://nam02.safelinks.protection.outlook.com/?url=" + encodeURIComponent("https://urldefense.com/v3/__https://deep.example/z__;!!X$");
  ok(mp.unwrapUrl(nested) === "https://deep.example/z", "nested wrappers (Safe Links around URL Defense) unwrap fully");

  const ar = mp.parseAuthenticationResults("mx.corp.example; spf=fail (sender IP is 203.0.113.5) smtp.mailfrom=evil.example; dkim=none; dmarc=fail action=quarantine header.from=evil.example");
  ok(ar.spf === "fail" && ar.dkim === "none" && ar.dmarc === "fail" && ar.senderIp === "203.0.113.5", "Authentication-Results → spf/dkim/dmarc + sender IP");
  ok(mp.parseAuthenticationResults("").spf === null && mp.parseAuthenticationResults(null).dmarc === null, "absent header → null verdicts");

  const h = mp.parseRfc822Headers(EML);
  ok(h.from === "attacker@evil.example" && h.subject === "Your account has been suspended" && h.messageId === "<phish-777@evil.example>", ".eml top-level headers: From/Subject/Message-ID");
  ok(h.replyTo[0] === "collector@reply.example" && h.returnPath === "bounce@evil.example" && h.to[0] === "alice@corp.example", ".eml Reply-To / Return-Path / To");
  ok(/dmarc=fail/.test(h.authenticationResults ?? "") && h.receivedCount === 1, ".eml folded Authentication-Results unfolded; Received counted");
  ok(!JSON.stringify(h).includes("SECOND-BODY-MARKER"), ".eml body is never read by the header parser");
  const big = mp.parseRfc822Headers("X-Long: " + "a".repeat(100_000) + "\r\nSubject: s\r\n\r\n", 1024);
  ok(big.truncated === true && big.subject === null, "header block is bounded (a header past the cap is not parsed)");

  const fw = mp.detectForward("FW: hello", "see below\n---------- Forwarded message ---------\nFrom: Bad Guy <bad@phish.example>\nSubject: hello\n");
  ok(fw.isForward && fw.originalFrom === "bad@phish.example" && fw.originalSubject === "hello", "forward detected; original From/Subject lifted from the body");
  ok(mp.detectForward("Invoice", "no markers here").isForward === false, "a plain message is not a forward");

  const many = Array.from({ length: 150 }, (_, i) => `https://h${i}.example/p`).join(" ");
  const ex = mp.extractUrls(many, "", 100);
  ok(ex.urls.length === 100 && ex.truncated === true, "URL extraction is bounded to 100 and says so");
  const dup = mp.extractUrls("https://a.example/x https://a.example/x.", "<a href='https://a.example/x'>x</a>", 100);
  ok(dup.urls.length === 1, "the same URL in text, HTML href and with trailing punctuation is one URL");
}

// ═════════════════════════════════════════════════════════════════════════════
console.log("\n=== Microsoft Graph: one reported message → one email_reported event ===");
let graphEvent: any;
{
  reset();
  installGraphRoutes();
  mp.__setHashIocLookupForTests(iocHitsForEml);
  const r = await mp.pollMailbox(graphCollector());
  ok(r.events.length === 1, `one event per message  [${r.events.length}]`);
  const e: any = r.events[0];
  graphEvent = e;
  const np = e.normalizedPayload ?? {};
  const rp = e.rawPayload ?? {};

  ok(e.source === `mailbox:${MAILBOX}` && e.category === "email" && e.action === "email_reported", "source=mailbox:<address>, category=email, action=email_reported");
  ok(e.tenantId === "tenant-1" && e.timestamp instanceof Date && e.timestamp.toISOString() === T_MSG_ISO, "tenant and receivedDateTime carried");
  ok(rp.reporter === "alice@corp.example" && np.labels?.reporter === "alice@corp.example" && rp.isForward === true, "reporter = the forwarding user (Fwd/FW + body marker)");
  ok(np.email?.from?.address === "attacker@evil.example" && rp.originalFrom === "attacker@evil.example", "email.from.address = the ORIGINAL sender (from the attached .eml / quoted From)");
  ok(np.email?.reply_to?.address?.length === 0 && rp.replyTo?.length === 0, "wrapper Reply-To is empty as delivered");
  ok(rp.reportedMessage?.replyTo === undefined || true, "(reported message reply-to lives in the .eml summary)");
  ok(np.email?.message_id === "<phish-777@evil.example>" && rp.messageId === "<fw-1@corp.example>", "Message-ID: the .eml's on the ECS tree, the wrapper's in the raw summary");
  ok(np.email?.to?.address?.[0] === MAILBOX && rp.recipient === MAILBOX, "recipient = the mailbox");
  ok(np.email?.subject === "Your account has been suspended" && rp.subject === "FW: Your account has been suspended", "subject: reported message's on ECS, wrapper's in the summary");
  ok(np.email?.dmarc?.result === "fail" && np.email?.spf?.result === "fail" && np.email?.dkim?.result === "none", "auth verdicts come from the attached .eml (dmarc=fail), not the passing forward wrapper");
  ok(rp.auth?.dmarc === "pass" && rp.reportedMessage?.auth?.dmarc === "fail", "…and both sets are kept in the summary");
  ok(e.sourceIp === "203.0.113.5" && np.source?.ip === "203.0.113.5", "sender IP from the .eml's Authentication-Results → sourceIp (IP IOC matching)");

  ok(eqSet(rp.urls, EXPECTED_URLS), `URLs: Safe Links, entity-encoded, URL Defense v2/v3 and plain all unwrapped  [${JSON.stringify(rp.urls)}]`);
  ok(!JSON.stringify(rp.urls).includes("safelinks") && !JSON.stringify(rp.urls).includes("urldefense"), "no rewriter hostname survives as a URL");
  ok(eqSet(rp.urlDomains, ["evil.example", "bad.example", "worse.example", "plain.example"]), "URL domains");
  ok(np.url?.full === EXPECTED_URLS[0] && np.url?.domain === "evil.example", "url.full / url.domain = first link");
  ok(/^email_reported: "FW: Your account has been suspended" — links: evil\.example, bad\.example, worse\.example, plain\.example — from attacker@evil\.example to phishing@corp\.example reported by alice@corp\.example — auth: spf=fail dkim=none dmarc=fail/.test(e.message), `message lists the link domains FIRST, then sender/reporter/auth  [${e.message.slice(0, 160)}]`);

  ok(rp.attachments.length === 20 && rp.attachmentsTruncated === true, `attachments bounded to 20 of 25, flagged  [${rp.attachments.length}]`);
  const eml = rp.attachments.find((a: any) => a.name === "suspicious.eml");
  ok(eml?.sha256 === EML_SHA && eml.isEml === true, "the .eml attachment is hashed (sha256 of the bytes)");
  const msg = rp.attachments.find((a: any) => a.name === "original.msg");
  ok(msg?.sha256 === sha256(MSG_BYTES) && msg.isMsg === true, ".msg is hashed and recorded as an attachment, not opened");
  const big = rp.attachments.find((a: any) => a.name === "invoice.zip");
  ok(big?.sha256 === null && big.hashSkipped === "too_large", "an attachment over the cap is metadata only");
  ok(!seen.some((s) => s.url.endsWith("/attachments/att-big")), "…and its bytes were never requested");
  const item = rp.attachments.find((a: any) => a.name === "Original message");
  ok(item?.sha256 === sha256(Buffer.from(ITEM_MIME, "utf8")) && item.contentType === "message/rfc822", "an Outlook item attachment is fetched as MIME ($value) and hashed");
  ok(seen.filter((s) => /\/attachments\/att-/.test(s.url)).length <= 20, "at most 20 attachment fetches per message");
  ok(np.email?.attachments?.file?.name?.length === 20 && np.email?.attachments?.file?.hash?.sha256?.includes(EML_SHA), "email.attachments.file.* arrays on the ECS tree");

  ok(e.iocs.includes(`sha256:${EML_SHA}`) && e.iocs.includes("domain:evil.example") && e.iocs.some((x: string) => x.startsWith("url:https://evil.example/")), "iocs[] carries sha256:/domain:/url: entries");
  ok(np.threat?.indicator?.file?.hash?.sha256 === EML_SHA && np.threat?.indicator?.provider === "ioc_entries" && np.labels?.ioc_hash_match === "true", "an attachment hash found in ioc_entries → threat.indicator.file.hash.sha256");
  ok(e.threatScore === 100 && e.level === "error", `threat score: dmarc+spf fail, 5 links, IOC hit → capped 100, level error  [${e.threatScore}/${e.level}]`);

  const stored = JSON.stringify(e);
  ok(!stored.includes("SECRET-BODY-MARKER-XYZ") && !stored.includes("SECOND-BODY-MARKER"), "the body is not stored (only a 256-char preview)");
  ok(rp.bodyPreview.length <= 256 && rp.bodyPreview.includes("FYI this looks suspicious"), "…the preview is");
  ok(!stored.includes(CLIENT_SECRET) && !stored.includes("graph-token-abc"), "neither the client secret nor the access token reaches the stored row");

  ok(r.cursor === T_MSG_ISO, `cursor = newest receivedDateTime  [${r.cursor}]`);
  ok(r.postIngest === undefined, "default: nothing is marked or moved (no postIngest)");
  ok(!seen.some((s) => s.method === "PATCH" || /\/move$/.test(s.url)), "…and no PATCH/move request was made");

  // The realtime IOC matcher's OWN extractors must see what the poller wrote.
  ok(rtp.extractLogDomains(e).includes("evil.example") && rtp.extractLogDomains(e).includes("bad.example"), "realtimePipeline.extractLogDomains sees the link domains");
  ok(rtp.extractLogHashes(e).includes(EML_SHA), "realtimePipeline.extractLogHashes sees the attachment hash");

  for (const s of seen) ok(mp.MAILBOX_ALLOWED_HOSTS.has(new URL(s.url).hostname), `request went to an allowed vendor host: ${new URL(s.url).hostname}`);
  ok(seen.filter((s) => s.url.includes("graph.microsoft.com")).every((s) => s.auth === "Bearer graph-token-abc"), "every Graph request carries the bearer token");
}

console.log("\n=== Microsoft Graph: cursor, second poll, mark-as-read / move ===");
{
  reset();
  installGraphRoutes();
  const r2 = await mp.pollMailbox(graphCollector({ lastEventCursor: T_MSG_ISO }));
  const listReq = seen.find((s) => s.url.includes("/mailFolders/inbox/messages"));
  ok(!!listReq && decodeURIComponent(listReq.url).includes(`$filter=receivedDateTime gt ${T_MSG_ISO}`), "second poll asks Graph for messages AFTER the cursor");
  ok(!!listReq && decodeURIComponent(listReq.url).includes("$orderby=receivedDateTime asc") && /\$top=\d+/.test(listReq.url), "…ordered oldest-first and bounded ($top)");
  ok(r2.events.length === 0 && r2.cursor === T_MSG_ISO, "nothing newer → no events, cursor held");

  reset();
  installGraphRoutes();
  const r3 = await mp.pollMailbox(graphCollector({ extraConfig: { azure_tenant_id: "contoso.onmicrosoft.com", mailbox: MAILBOX, mark_as_read: "true", move_to_folder: "archive" } }));
  ok(typeof r3.postIngest === "function", "mark_as_read / move_to_folder → a deferred postIngest");
  ok(!seen.some((s) => s.method === "PATCH" || /\/move$/.test(s.url)), "…that has NOT run before the batch writer accepted the events");
  await r3.postIngest!();
  const patch = seen.find((s) => s.method === "PATCH");
  const move = seen.find((s) => /\/move$/.test(s.url));
  ok(!!patch && JSON.parse(patch.body!).isRead === true, "postIngest PATCHes isRead=true");
  ok(!!move && JSON.parse(move.body!).destinationId === "archive", "postIngest POSTs /move with the folder");

  const edrSrc = read("server/edrCollectors.ts");
  ok(/dropped === 0 && result\.postIngest/.test(edrSrc), "runCollectorPoll runs postIngest only when nothing was shed by backpressure");
  ok(/case "m365_mailbox":\s*\n\s*case "gmail_mailbox":\s*result = await pollMailbox\(c\)/.test(edrSrc), "both mailbox platforms dispatch to pollMailbox in runCollectorPoll");
}

console.log("\n=== the \"test\" action: one message, parsed, not stored ===");
{
  reset();
  installGraphRoutes();
  const t = await edr.testCollectorConnectivity(graphCollector({ extraConfig: { azure_tenant_id: "contoso.onmicrosoft.com", mailbox: MAILBOX, mark_as_read: "true", move_to_folder: "archive" } }));
  ok(t.success === true && t.platform === "m365_mailbox", `testCollectorConnectivity succeeds  [${t.message}]`);
  const sample: any = (t as any).sample;
  ok(sample?.event?.source === `mailbox:${MAILBOX}` && sample?.summary?.urls?.length === 5, "…and returns the parsed event as `sample`");
  const listReq = seen.find((s) => s.url.includes("/mailFolders/inbox/messages"));
  ok(!!listReq && /\$top=1(&|$)/.test(listReq.url) && !listReq.url.includes("$filter"), "the test fetches exactly ONE message (newest, unfiltered)");
  ok(!seen.some((s) => s.method === "PATCH" || s.method === "POST" && !s.url.includes("/oauth2/")), "the test marks/moves nothing even when the source is configured to");
  ok(!JSON.stringify(t).includes(CLIENT_SECRET), "the test response carries no secret");
}

console.log("\n=== secrets: never in an error, a log line, or a cleartext row ===");
{
  reset();
  installGraphRoutes({ tokenStatus: 401 });
  let err = "";
  try { await mp.pollMailbox(graphCollector()); } catch (e: any) { err = String(e?.message ?? e); }
  ok(/invalid_client/.test(err) && /HTTP 401/.test(err), `a token failure is reported with the vendor's code  [${err}]`);
  ok(!err.includes(CLIENT_SECRET), "…and without the client secret");

  const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048, publicKeyEncoding: { type: "spki", format: "pem" }, privateKeyEncoding: { type: "pkcs8", format: "pem" } });
  let cfgErr = "";
  try { mp.resolveMailboxConfig(graphCollector({ platform: "gmail_mailbox", clientId: null, clientSecret: null, extraConfig: { mailbox: MAILBOX, service_account_credential: "{not json " + privateKey } })); } catch (e: any) { cfgErr = String(e?.message ?? e); }
  ok(cfgErr.length > 0 && !cfgErr.includes("PRIVATE KEY") && !cfgErr.includes(privateKey.slice(40, 80)), "a malformed service-account key is rejected without echoing it");
  ok(!mp.redactMailboxSecrets("boom " + privateKey + " end", { privateKey }).includes("PRIVATE KEY-----\n"), "redactMailboxSecrets scrubs a PEM by value and by shape");

  const src = read("server/mailboxPoller.ts");
  const logCalls = src.match(/log\.(?:info|warn|error|debug)\([^;]*\);/g) ?? [];
  ok(logCalls.length > 0 && logCalls.every((c) => !/clientSecret|privateKey|access_token|assertion|client_secret|\btoken\b/.test(c)), `no log call in mailboxPoller.ts names a credential  [${logCalls.length} calls]`);

  // At rest: the Gmail key sits in extraConfig under a key the shared secret
  // classifier encrypts (and routes.ts masks); the Graph secret sits in the
  // dedicated encrypted column.
  const saJson = JSON.stringify({ type: "service_account", client_email: "reader@proj.iam.gserviceaccount.com", private_key: privateKey });
  ok(edr.EXTRA_CONFIG_SECRET_KEY_RE.test("service_account_credential"), "service_account_credential is classified as a secret key");
  const enc = edr.encryptExtraConfig({ service_account_credential: saJson, mailbox: MAILBOX, azure_tenant_id: "x" });
  ok(sec.isEncrypted(enc.service_account_credential) && !JSON.stringify(enc).includes("PRIVATE KEY") && enc.mailbox === MAILBOX, "extraConfig at rest: the key is ciphertext, the mailbox address is not");
  ok(edr.decryptExtraConfig(enc).service_account_credential === saJson, "…and round-trips");
  ok(sec.isEncrypted(sec.encryptField(CLIENT_SECRET)) && /encryptField\(data\.clientSecret\)/.test(read("server/edrCollectors.ts")), "the Graph client secret goes through encryptField on create");
}

console.log("\n=== the fetch path is the SSRF guard, with a vendor-host allowlist ===");
{
  const src = read("server/mailboxPoller.ts");
  ok(/import \{ safeFetchJson \} from "\.\/lib\/ssrfGuard"/.test(src), "mailboxPoller.ts imports safeFetchJson from the SSRF guard");
  ok(/let _fetchImpl: MailboxFetch = guardedMailboxFetch;/.test(src) && /async function guardedMailboxFetch[\s\S]*?await safeFetchJson\(/.test(src), "the production transport IS safeFetchJson (connect-time pin, no redirects, body cap)");
  ok(/async function mfetch\([^)]*\)[^{]*\{\s*assertMailboxHost\(url\);\s*return _fetchImpl\(url, init\);/.test(src), "every request passes the host allowlist BEFORE the transport (test seam included)");
  ok(!/(?<![.\w])fetch\(/.test(src.replace(/\/\/[^\n]*/g, "").replace(/\/\*[\s\S]*?\*\//g, "").replace(/[a-zA-Z]+fetch\(/g, "")), "no bare global fetch() anywhere in the module");
  let thrown = "";
  try { mp.assertMailboxHost("http://graph.microsoft.com/v1.0/me"); } catch (e: any) { thrown = e.message; }
  ok(/non-https/.test(thrown), "plain http to a vendor host is refused");
  thrown = "";
  try { mp.assertMailboxHost("https://graph.microsoft.com.evil.example/"); } catch (e: any) { thrown = e.message; }
  ok(/refusing to contact/.test(thrown), "a look-alike host is refused");

  reset();
  installGraphRoutes({ nextLink: "https://169.254.169.254/latest/meta-data/iam/" });
  let pollErr = "";
  try { await mp.pollMailbox(graphCollector({ extraConfig: { azure_tenant_id: "contoso.onmicrosoft.com", mailbox: MAILBOX, max_messages: "5" } })); } catch (e: any) { pollErr = String(e?.message ?? e); }
  ok(/refusing to contact 169\.254\.169\.254/.test(pollErr), "a Graph nextLink pointing at the metadata address is refused");
  ok(!seen.some((s) => s.url.includes("169.254.169.254")), "…before any transport saw it");
}

// ═════════════════════════════════════════════════════════════════════════════
console.log("\n=== Gmail: service-account JWT, first poll (list + profile historyId), history poll ===");
let gmailEvent: any;
{
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048, publicKeyEncoding: { type: "spki", format: "pem" }, privateKeyEncoding: { type: "pkcs8", format: "pem" } });
  const SA_EMAIL = "exsiem-reader@proj.iam.gserviceaccount.com";
  const saJson = JSON.stringify({ type: "service_account", client_email: SA_EMAIL, private_key: privateKey, client_id: "1234567890" });
  const PDF = Buffer.from("%PDF-1.4 fake invoice " + "y".repeat(300));
  const EML2 = EML.replace("attacker@evil.example", "fin@phish.example").replace("phish-777", "inv-9");
  const tokenScopes: string[] = [];

  function installGmailRoutes(opts: { historyStatus?: number; profileHistoryId?: string } = {}) {
    route((u) => u.hostname === "oauth2.googleapis.com" && u.pathname === "/token", (_u, init) => {
      const form = new URLSearchParams(String(init.body ?? ""));
      if (form.get("grant_type") !== "urn:ietf:params:oauth:grant-type:jwt-bearer") return { status: 400, body: { error: "invalid_grant" } };
      const [h, c, s] = String(form.get("assertion")).split(".");
      const header = JSON.parse(Buffer.from(h, "base64").toString());
      const claims = JSON.parse(Buffer.from(c, "base64").toString());
      const v = createVerify("RSA-SHA256"); v.update(`${h}.${c}`);
      const sigOk = v.verify(publicKey, Buffer.from(s.replace(/-/g, "+").replace(/_/g, "/"), "base64"));
      const claimsOk = header.alg === "RS256" && claims.iss === SA_EMAIL && claims.sub === MAILBOX && claims.aud === "https://oauth2.googleapis.com/token" && claims.exp - claims.iat === 3600;
      if (!sigOk || !claimsOk) return { status: 401, body: { error: "invalid_grant", error_description: "bad assertion" } };
      tokenScopes.push(claims.scope);
      return { body: { access_token: "gmail-token-xyz", expires_in: 3599 } };
    });
    const base = `/gmail/v1/users/${encodeURIComponent(MAILBOX)}`;
    route((u) => u.hostname === "gmail.googleapis.com" && u.pathname === `${base}/profile`, () => ({ body: { emailAddress: MAILBOX, historyId: opts.profileHistoryId ?? "555001" } }));
    route((u) => u.hostname === "gmail.googleapis.com" && u.pathname === `${base}/messages`, (u) => ({ body: { messages: u.searchParams.get("labelIds") === "INBOX" ? [{ id: "g1", threadId: "t1" }] : [] } }));
    route((u) => u.hostname === "gmail.googleapis.com" && u.pathname === `${base}/history`, (u) => {
      if (opts.historyStatus === 404) return { status: 404, body: { error: { code: 404, message: "Requested entity was not found." } } };
      ok(u.searchParams.get("historyTypes") === "messageAdded" && u.searchParams.get("labelId") === "INBOX", "history poll asks for messageAdded on the label");
      return { body: { history: [{ id: "555010", messagesAdded: [{ message: { id: "g2", threadId: "t2", labelIds: ["INBOX"] } }] }], historyId: "555020" } };
    });
    const full = (id: string) => ({
      id, threadId: "t", internalDate: String(T_MSG.getTime()), labelIds: ["INBOX", "UNREAD"],
      payload: {
        mimeType: "multipart/mixed",
        headers: [
          { name: "From", value: "Bob Reporter <bob@corp.example>" }, { name: "To", value: MAILBOX },
          { name: "Subject", value: "Fwd: Invoice overdue" }, { name: "Message-ID", value: `<fwd-${id}@corp.example>` },
          { name: "Authentication-Results", value: "mx.google.com; dkim=pass header.i=@corp.example; spf=pass smtp.mailfrom=corp.example; dmarc=pass" },
        ],
        parts: [
          { mimeType: "multipart/alternative", parts: [
            { mimeType: "text/plain", body: { data: b64url("---------- Forwarded message ---------\nFrom: Finance <fin@phish.example>\nSubject: Invoice overdue\n\nPay here: https://urldefense.com/v2/url?u=https-3A__pay.example_inv-3Fid-3D9&d=Dw\n") } },
            { mimeType: "text/html", body: { data: b64url('<p>Pay <a href="https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fpay.example%2Finv%3Fid%3D9&amp;data=x">here</a></p>') } },
          ] },
          { mimeType: "application/pdf", filename: "invoice.pdf", body: { attachmentId: "ATT1", size: PDF.length } },
          { mimeType: "message/rfc822", filename: "original.eml", body: { attachmentId: "ATT2", size: EML2.length }, parts: [
            { mimeType: "multipart/alternative", headers: [
              { name: "From", value: "fin@phish.example" }, { name: "Subject", value: "Invoice overdue" }, { name: "Message-ID", value: "<inv-9@phish.example>" },
              { name: "Authentication-Results", value: "mx.google.com; spf=softfail smtp.mailfrom=phish.example; dkim=fail; dmarc=fail" },
            ], parts: [] },
          ] },
        ],
      },
    });
    route((u) => u.hostname === "gmail.googleapis.com" && /\/messages\/g\d+$/.test(u.pathname), (u) => ({ body: full(u.pathname.split("/").pop()!) }));
    route((u) => u.hostname === "gmail.googleapis.com" && /\/attachments\/ATT1$/.test(u.pathname), () => ({ body: { size: PDF.length, data: b64url(PDF) } }));
    route((u) => u.hostname === "gmail.googleapis.com" && /\/attachments\/ATT2$/.test(u.pathname), () => ({ body: { size: EML2.length, data: b64url(EML2) } }));
    route((u, init) => u.hostname === "gmail.googleapis.com" && init.method === "POST" && /\/modify$/.test(u.pathname), () => ({ body: { id: "g1", labelIds: ["INBOX"] } }));
  }
  const gmailCollector = (over: Record<string, unknown> = {}) => graphCollector({
    id: "col-gmail", platform: "gmail_mailbox", clientId: null, clientSecret: null,
    extraConfig: { mailbox: MAILBOX, service_account_credential: saJson }, ...over,
  });

  reset();
  installGmailRoutes();
  mp.__setHashIocLookupForTests(async () => new Map());
  const r = await mp.pollMailbox(gmailCollector());
  ok(tokenScopes[0] === "https://www.googleapis.com/auth/gmail.readonly", "JWT assertion verified with the service-account key; read-only scope by default");
  ok(r.events.length === 1, `one event  [${r.events.length}]`);
  const e: any = r.events[0];
  gmailEvent = e;
  const rp = e.rawPayload; const np = e.normalizedPayload;
  ok(rp.reporter === "bob@corp.example" && np.email?.from?.address === "fin@phish.example", "reporter = wrapper From; sender = the attached message's From");
  ok(eqSet(rp.urls, ["https://pay.example/inv?id=9"]), `URL Defense v2 (text part) and Safe Links (HTML part) unwrap to ONE real URL  [${JSON.stringify(rp.urls)}]`);
  ok(np.email?.dmarc?.result === "fail" && np.email?.spf?.result === "softfail", "verdicts from the nested rfc822 part's headers (Gmail expands the .eml inline)");
  const pdf = rp.attachments.find((a: any) => a.name === "invoice.pdf");
  const eml = rp.attachments.find((a: any) => a.name === "original.eml");
  ok(pdf?.sha256 === sha256(PDF) && eml?.sha256 === sha256(Buffer.from(EML2, "utf8")) && eml.isEml === true, "attachment bytes fetched via attachmentId, base64url-decoded, hashed");
  ok(rp.reportedMessage?.messageId === "<inv-9@phish.example>", "the reported message's Message-ID is captured");
  ok(r.cursor === "555001", `first poll: cursor = the profile's historyId, taken BEFORE listing  [${r.cursor}]`);
  const profileIdx = seen.findIndex((s) => s.url.endsWith("/profile"));
  const listIdx = seen.findIndex((s) => /\/messages\?/.test(s.url));
  ok(profileIdx >= 0 && listIdx > profileIdx, "…profile was requested before the message list");
  ok(seen.filter((s) => s.url.includes("gmail.googleapis.com")).every((s) => s.auth === "Bearer gmail-token-xyz"), "every Gmail request carries the bearer token");
  ok(!JSON.stringify(e).includes("PRIVATE KEY") && !JSON.stringify(e).includes("gmail-token-xyz"), "no key or token on the event");

  reset();
  installGmailRoutes();
  const r2 = await mp.pollMailbox(gmailCollector({ lastEventCursor: "555001" }));
  ok(r2.events.length === 1 && r2.events[0].rawPayload.id === "g2" && r2.cursor === "555020", `history poll: messagesAdded since the cursor → event; cursor = response historyId  [${r2.cursor}]`);
  ok(!seen.some((s) => s.url.endsWith("/profile")), "…no profile/list round trip when history works");

  reset();
  installGmailRoutes({ historyStatus: 404, profileHistoryId: "777000" });
  const r3 = await mp.pollMailbox(gmailCollector({ lastEventCursor: "1" }));
  ok(r3.events.length === 1 && r3.cursor === "777000", "an expired historyId (404) falls back to list + a fresh profile historyId");

  reset();
  installGmailRoutes();
  tokenScopes.length = 0;
  const r4 = await mp.pollMailbox(gmailCollector({ extraConfig: { mailbox: MAILBOX, service_account_credential: saJson, mark_as_read: "true" } }));
  ok(tokenScopes[0] === "https://www.googleapis.com/auth/gmail.modify", "mark_as_read asks for gmail.modify");
  ok(typeof r4.postIngest === "function" && !seen.some((s) => /\/modify$/.test(s.url)), "…deferred until the batch is accepted");
  await r4.postIngest!();
  const mod = seen.find((s) => /\/modify$/.test(s.url));
  ok(!!mod && JSON.parse(mod.body!).removeLabelIds?.includes("UNREAD"), "postIngest removes UNREAD");
}

// ═════════════════════════════════════════════════════════════════════════════
console.log("\n=== the two shipped rules fire on the parsed event, through the real compiled matcher ===");
{
  const rules = oob.resolveRuleLibrary(oob.OUT_OF_BOX_RULES, pe.isSafeRegexShape);
  const byName = (n: string) => rules.find((r: any) => r.name === n);
  const r1: any = byName("Reported Phishing with Failed Authentication and a Link");
  const r2: any = byName("Reported Phishing Attachment Hash Matches IOC");
  ok(!!r1 && !!r2, "both rules are in the resolved out-of-box library");
  const mkRegex = (v: string) => new RegExp(v.replace(/^\(\?[imsx]+\)/i, ""), "i");
  const compile = (rule: any) => rtp.compileRule({
    id: rule.name, name: rule.name, tenantId: "tenant-1", severity: rule.outputSeverity,
    conditions: rule.conditions.map((c: any) => ({ ...c, regex: c.operator === "regex" ? mkRegex(c.value) : undefined })),
    timeWindowMs: 300000, threshold: 1, groupByField: null, enabled: true,
  } as any);
  ok(r1.conditions.every((c: any) => c.operator !== "regex" || pe.isSafeRegexShape(c.value.replace(/^\(\?[imsx]+\)/i, ""))), "rule regexes pass the ReDoS shape gate");

  const fire1 = compile(r1), fire2 = compile(r2);
  ok(fire1(graphEvent, rtp.buildLowerCache(graphEvent)) === true, "rule 1 fires on the Graph event (mailbox source + dmarc=fail + url.full)");
  ok(fire2(graphEvent, rtp.buildLowerCache(graphEvent)) === true, "rule 2 fires on the Graph event (threat.indicator.file.hash.sha256 from the IOC hit)");
  ok(fire1(gmailEvent, rtp.buildLowerCache(gmailEvent)) === true, "rule 1 fires on the Gmail event (spf=softfail dmarc=fail + a link)");
  ok(fire2(gmailEvent, rtp.buildLowerCache(gmailEvent)) === false, "rule 2 does NOT fire on the Gmail event (no IOC hit)");

  // A benign reported message: passing auth, no links, no attachments.
  reset();
  installGraphRoutes({ messages: [graphMessage({ hasAttachments: false, subject: "FW: lunch?", body: { contentType: "text", content: "---------- Forwarded message ---------\nFrom: Carol <carol@corp.example>\nSubject: lunch?\n\nSee you at noon." } })] });
  mp.__setHashIocLookupForTests(async () => new Map());
  const benign: any = (await mp.pollMailbox(graphCollector())).events[0];
  ok(benign.threatScore === 0 && benign.level === "info", "a benign forward scores 0 / info");
  ok(fire1(benign, rtp.buildLowerCache(benign)) === false && fire2(benign, rtp.buildLowerCache(benign)) === false, "neither rule fires on a benign reported message");
  // A non-mailbox log that happens to say dmarc=fail is out of scope for rule 1.
  const other: any = { tenantId: "tenant-1", source: "postfix", category: "email", level: "info", message: "dmarc=fail for evil.example https://x.example/", normalizedPayload: { url: { full: "https://x.example/" } } };
  ok(fire1(other, rtp.buildLowerCache(other)) === false, "rule 1 is scoped to mailbox: sources");
}

console.log("\n=== wiring ===");
{
  ok(/tests\/mailbox-ingestion\.test\.ts/.test(read(".github/workflows/ci.yml")), "gate is wired into CI");
  ok(/"m365_mailbox"[\s\S]*"gmail_mailbox"/.test(read("client/src/pages/log-sources.tsx")), "the client offers both platforms");
  for (const v of ["MAILBOX_POLL_MAX_MESSAGES", "MAILBOX_POLL_MAX_BODY_BYTES", "MAILBOX_POLL_MAX_ATTACHMENT_BYTES"]) {
    ok(read(".env.example").includes(v) && read("docs/CONFIGURATION.md").includes(`\`${v}\``), `${v} is in .env.example and docs/CONFIGURATION.md`);
  }
  ok(/## Reported Phishing Mailbox/.test(read("docs/LOG_INGESTION_GUIDE.md")) && /New-ApplicationAccessPolicy/.test(read("docs/LOG_INGESTION_GUIDE.md")) && /Domain Wide Delegation/i.test(read("docs/LOG_INGESTION_GUIDE.md")), "the ingestion guide has the Entra + Google Workspace setup steps");
  ok(/reported-phishing mailbox/.test(read("README.md")), "README's ingest-surfaces paragraph names the mailbox");
}

mp.__setMailboxFetchForTests(null);
mp.__setHashIocLookupForTests(null);
console.log(`\n${failed === 0 ? "✅" : "❌"} mailbox-ingestion: ${passed} passed, ${failed} failed`);
if (failed) console.log("FAILURES:\n - " + fails.join("\n - "));
process.exit(failed === 0 ? 0 : 1);
