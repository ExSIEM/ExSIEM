/**
 * Helpers shared by the route modules split out of server/routes.ts.
 *
 * Two things live here because more than one domain needs them and neither
 * belongs to any single domain:
 *
 *  - the multipart upload configuration (`upload`) and its MIME/extension
 *    allowlists. The EXTENSION is authoritative and always required, so an .exe
 *    cannot ride in under a text MIME; the MIME list is broad because browsers
 *    and operating systems genuinely disagree about what a .csv is.
 *  - the config-time outbound URL check (`isAllowedFetchUrl`) and the loopback
 *    literal test (`isLoopbackEndpoint`) — the SSRF guards every
 *    integration-configuring route runs before storing a URL the server will
 *    later fetch.
 *
 * Moved VERBATIM so the domains that need them can be lifted out of routes.ts;
 * routes.ts imports them back, so nothing changed for any caller.
 *
 * #StumpIndustriesLLC;)
 */
import { isMetadataHost, isPrivateHost, privateOutboundAllowed } from "../lib/ssrfGuard";
import multer from "multer";

// Browsers and operating systems disagree wildly on the MIME type for a .csv:
// Chrome on a machine with Excel installed sends application/vnd.ms-excel,
// many send application/octet-stream when the OS has no mapping, and text/csv
// is only one of several correct answers. The old allowlist accepted ONLY
// text/csv / text/plain / application/json, so the dashboard's primary
// "Upload Security Logs" feature rejected a large share of genuine CSV uploads
// with "Invalid file type" — verified: a .csv sent as application/vnd.ms-excel
// or application/octet-stream was refused. The extension is still required (so
// an .exe can't ride in under a text MIME), and the three accepted extensions
// are all text formats parsed and normalised downstream, so broadening the MIME
// side to the real-world variants is safe. An empty or octet-stream MIME — the
// generic "unknown" fallbacks — is accepted only when the extension is valid.
export const SECURITY_LOG_UPLOAD_MIMES = new Set([
  'text/csv', 'application/csv', 'application/x-csv', 'text/x-csv',
  'text/comma-separated-values', 'application/vnd.ms-excel',
  'text/plain', 'text/x-log',
  'application/json', 'text/json',
]);
export const GENERIC_UPLOAD_MIMES = new Set(['application/octet-stream', '']);
// .log included: BindPlane/Fluent Bit agents ship files named *.log — the
// advertised upload endpoints rejecting the forwarder's default filename was
// an operational trap (Build 47 audit). A .log file takes the same plain-text
// parse path as .txt.
export const SECURITY_LOG_UPLOAD_EXTENSIONS = ['.csv', '.txt', '.json', '.log'];

export const upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: 10 * 1024 * 1024, // 10MB limit
    // busboy's defaults for everything except fileSize are Infinity: a
    // multipart body may carry any number of 1 MB text parts, each buffered
    // into req.body, so one request could hold gigabytes of heap. One file,
    // a handful of small fields, nothing else.
    files: 1,
    fields: 20,
    parts: 25,
    fieldSize: 64 * 1024,
  },
  fileFilter: (req, file, cb) => {
    const mime = (file.mimetype || '').toLowerCase().split(';')[0].trim();
    const hasValidExtension = SECURITY_LOG_UPLOAD_EXTENSIONS.some((ext) =>
      file.originalname.toLowerCase().endsWith(ext)
    );
    // The extension is authoritative — it selects the parse path and is always
    // required. The MIME must be either a recognised text/CSV/JSON variant or a
    // generic fallback; it can never be the ONLY thing on the allowlist.
    const hasAcceptableMime = SECURITY_LOG_UPLOAD_MIMES.has(mime) || GENERIC_UPLOAD_MIMES.has(mime);

    if (hasValidExtension && hasAcceptableMime) {
      cb(null, true);
    } else {
      cb(new Error('Invalid file type. Only CSV, TXT, and JSON files are allowed.'));
    }
  },
});

// Local AI model types that legitimately run on the same host — exempt from SSRF check
export const LOCAL_AI_MODEL_TYPES = new Set([
  "local", "ollama", "vllm", "llamafile", "gguf", "transformers", "onnx", "tensorrt",
]);

// Block SSRF targets: loopback, private ranges, link-local, cloud metadata.
// Local AI model types (Ollama, vLLM, etc.) are exempt when LOCAL_AI_ALLOWED=true
// or when explicitly flagged as a local model type in the request body.
/**
 * Config-time outbound URL check.
 *
 * `allowPrivateIntegration` opts an EDR/collector configuration into the same
 * policy the POLLER already honours. server/edrCollectors.ts checks
 * EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS at poll time and the create/update/test
 * routes did not, so the documented switch for on-prem Splunk/Elastic let the
 * collector run but not be configured — the API refused the URL before it could
 * ever be polled. Metadata stays blocked in both modes.
 */
export function isAllowedFetchUrl(raw: string, modelType?: string, allowPrivateIntegration = false): boolean {
  let url: URL;
  try { url = new URL(raw); } catch { return false; }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return false;
  const h = url.hostname.toLowerCase().replace(/^\[|\]$/g, '');

  // Local AI backends (Ollama/vLLM/llamafile, etc.) run on the same host. For
  // those model types ONLY, permit loopback — but never RFC1918/link-local/
  // metadata, even here (a request-supplied modelType must not open the door to
  // internal-network or cloud-metadata SSRF).
  const isLocalModelType = modelType && LOCAL_AI_MODEL_TYPES.has(modelType);
  if (isLocalModelType) {
    const isLoopback = h === 'localhost' || /^127\./.test(h) || h === '::1' || h.startsWith('::ffff:127.');
    if (isLoopback) return true;
    // non-loopback hosts fall through to the standard public-only check below
  }

  // Delegate to the single hardened SSRF host check (server/lib/ssrfGuard.ts),
  // which blocks loopback, RFC1918, link-local/metadata (169.254.169.254),
  // CGNAT, IPv6 ULA/link-local, IPv4-mapped IPv6, decimal/hex/octal IP
  // encodings, and metadata hostnames — closing the literal-IP bypasses the old
  // dotted-quad-only regexes missed (e.g. 127.0.0.2, 2130706434, 0x7f000001).
  if (allowPrivateIntegration && privateOutboundAllowed()) return !isMetadataHost(h);
  return !isPrivateHost(h);
}

// A loopback endpoint literal (localhost / 127.x / ::1). Local AI runtimes
// (Ollama, vLLM, llamafile, …) legitimately run on the same host, so the
// DNS-resolving SSRF re-check may be skipped ONLY for a literal loopback host.
// It must NOT be skipped based on a request-supplied modelType: a caller who
// declares modelType:"ollama" with endpoint a HOSTNAME that resolves to an
// internal/metadata IP would otherwise bypass the resolving check entirely
// (the literal isAllowedFetchUrl check can't see where a hostname resolves),
// turning the model /test into an SSRF read-oracle against the internal network.
export function isLoopbackEndpoint(raw: string): boolean {
  try {
    const h = new URL(raw).hostname.toLowerCase().replace(/^\[|\]$/g, '');
    return h === 'localhost' || /^127\./.test(h) || h === '::1' || h.startsWith('::ffff:127.');
  } catch {
    return false;
  }
}
