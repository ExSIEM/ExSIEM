/**
 * ExSIEM Agent Identity client — the SPAWN-TIME HOOK.
 *
 * This is the half that runs inside the AI agent's process. It exists because
 * the security property the Agent Identity Service depends on is created HERE,
 * not on the server: the agent generates its own Ed25519 key pair at spawn and
 * sends only the public half. ExSIEM never sees the private key, which is
 * precisely why a verified request signature means something — the server could
 * not have produced it.
 *
 * THE LIFECYCLE THIS IMPLEMENTS
 *
 *   spawn    → generateIdentityKeys()   private key stays in this process
 *   register → the SPAWNER posts the public key with a human's credentials.
 *              The agent does not register itself: an agent that could vouch for
 *              its own capabilities is not a least-privilege system, it is an
 *              agent with a self-service permissions API.
 *   attest   → every few minutes, sign a challenge, get a short-lived token
 *   act      → sign each request; present token + signature; obey the verdict
 *   die      → drop the key. It was never persisted, so this is just exit.
 *
 * WHAT "NEVER PERSISTED" IS AND IS NOT. `generateIdentityKeys()` keeps the
 * private key as a KeyObject in memory and never writes it to disk. That is a
 * real reduction in exposure — no key file to exfiltrate, no key surviving the
 * process, no key in a backup. It is NOT protection against an attacker who is
 * already executing in this process or can read its memory; such an attacker
 * gets the key and signs perfectly valid requests. Secure key custody in an
 * untrusted runtime is an open problem, and this module does not solve it. What
 * the surrounding system gives you instead is containment: every action is
 * attributable to one instance, and one call revokes it.
 *
 * NO NETWORK IN THE CRYPTO PATH. Key generation, canonicalisation and signing
 * are pure functions of their inputs and are exported separately from the HTTP
 * client, so the signing contract is tested directly rather than through a
 * mocked transport.
 *
 * CommonJS, like the rest of agent/ — these ship to endpoints and runtimes that
 * are not necessarily ESM.
 */

'use strict';

const crypto = require('crypto');

/** Must match server/agentIdentityService.ts. Both sides are asserted in tests. */
const CANONICAL_SEPARATOR = '|';

// ── Keys ──────────────────────────────────────────────────────────────────────

/**
 * Generate this instance's key pair. Call once, at spawn, before anything else.
 * Returns the private key as a KeyObject (kept in memory) and the public key as
 * base64 SPKI — the exact form the AIS registration endpoint expects.
 */
function generateIdentityKeys() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  return {
    privateKey,
    publicKeyBase64: publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
  };
}

// ── The signing contract ──────────────────────────────────────────────────────

/**
 * Hash of the action's parameters. The parameters themselves are NOT sent to the
 * AIS — the hash binds the signature to exactly these arguments while leaving
 * the arguments (which may be sensitive: a query, a file path, a recipient) with
 * the caller. A gateway that wants to check them still can, because it can
 * recompute the same hash.
 *
 * JSON.stringify key order is the contract. Both sides must serialise the same
 * object the same way, so pass the same object you send downstream rather than
 * rebuilding it.
 */
function paramsHash(params) {
  return crypto.createHash('sha256').update(JSON.stringify(params || {}), 'utf8').digest('hex');
}

/** The exact bytes signed. Field order is part of the protocol. */
function canonicalRequest(instanceId, action, hash, timestamp) {
  return [instanceId, action, hash, timestamp].join(CANONICAL_SEPARATOR);
}

/**
 * Sign one request. `timestamp` is included in the signed bytes and checked
 * against the server's clock, so a signature captured off the wire stops being
 * usable within a couple of minutes rather than lasting as long as the token.
 */
function signRequest(privateKey, instanceId, action, params, timestamp) {
  const ts = timestamp === undefined ? Date.now() : timestamp;
  const canonical = canonicalRequest(instanceId, action, paramsHash(params), ts);
  return {
    timestamp: ts,
    signatureBase64: crypto.sign(null, Buffer.from(canonical, 'utf8'), privateKey).toString('base64'),
  };
}

/** Proof of key possession for the attestation exchange. Action is fixed to
 *  `attest`, and because the action is inside the signed bytes, this signature
 *  cannot be spent as an action signature for anything else. */
function signAttestChallenge(privateKey, instanceId, timestamp) {
  return signRequest(privateKey, instanceId, 'attest', {}, timestamp);
}

/** Response to a peer's challenge. The nonce is the PEER's — that is what makes
 *  this a live proof rather than a transcript anyone could have recorded. */
function signPeerChallenge(privateKey, instanceId, nonce, timestamp) {
  const ts = timestamp === undefined ? Date.now() : timestamp;
  const nonceHash = crypto.createHash('sha256').update(String(nonce), 'utf8').digest('hex');
  const canonical = canonicalRequest(instanceId, 'peer_attest', nonceHash, ts);
  return {
    timestamp: ts,
    signatureBase64: crypto.sign(null, Buffer.from(canonical, 'utf8'), privateKey).toString('base64'),
  };
}

/** The VERIFIER's own proof for /verify-peer: this instance signs that it is
 *  asking about THIS peer with THIS challenge. Without it the AIS only checked
 *  that the named verifier existed — and an instance id is not a secret — so
 *  anyone holding a peer's fresh challenge answer could read the peer's owner
 *  and grant. Same canonical form as every other request, action `verify_peer`.
 *  `{ nonce, peerInstanceId }` is spelled in that key order on purpose: it is
 *  already the sorted-key order, so JSON.stringify of it IS the server's
 *  canonical params JSON and the two sides hash identical bytes. */
function signPeerVerification(privateKey, instanceId, peerInstanceId, nonce, timestamp) {
  return signRequest(privateKey, instanceId, 'verify_peer', { nonce: String(nonce), peerInstanceId: String(peerInstanceId) }, timestamp);
}

/** A challenge to hand a peer. 32 bytes of CSPRNG — a nonce a peer can predict
 *  is not a challenge. */
function newNonce() {
  return crypto.randomBytes(32).toString('base64url');
}

// ── Client ────────────────────────────────────────────────────────────────────

/**
 * Create the runtime client an agent uses for its whole life.
 *
 * `baseUrl`     ExSIEM base, e.g. https://siem.corp.example
 * `tenantId`    the tenant the instance was registered in
 * `instanceId`  returned by the spawner's registration call
 * `privateKey`  the KeyObject from generateIdentityKeys()
 * `fetchImpl`   injectable transport (tests pass a fake; no network in CI)
 */
function createAgentIdentityClient(opts) {
  const baseUrl = String(opts.baseUrl || '').replace(/\/+$/, '');
  const tenantId = opts.tenantId;
  const instanceId = opts.instanceId;
  const privateKey = opts.privateKey;
  const doFetch = opts.fetchImpl || globalThis.fetch;
  /** Re-attest this many ms BEFORE expiry, so a request never races the boundary. */
  const renewMarginMs = opts.renewMarginMs === undefined ? 30_000 : opts.renewMarginMs;

  if (!baseUrl || !tenantId || !instanceId || !privateKey) {
    throw new Error('createAgentIdentityClient requires baseUrl, tenantId, instanceId and privateKey');
  }
  if (typeof doFetch !== 'function') {
    throw new Error('no fetch implementation available — pass fetchImpl');
  }

  let token = null;
  let tokenExpiresMs = 0;

  async function post(path, body) {
    const res = await doFetch(`${baseUrl}${path}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
    });
    let json = {};
    try { json = await res.json(); } catch { /* a non-JSON body is handled by the caller via status */ }
    return { status: res.status, json };
  }

  /** Fetch a token, unconditionally. */
  async function attest() {
    const proof = signAttestChallenge(privateKey, instanceId);
    const { status, json } = await post('/api/ais/attest', {
      tenantId, instanceId, timestamp: proof.timestamp, signatureBase64: proof.signatureBase64,
    });
    if (status !== 200 || !json.ok) {
      token = null; tokenExpiresMs = 0;
      // Surfaced, not swallowed. A revoked agent finds out here, and the right
      // response to "I have been revoked" is to stop — not to keep retrying.
      const err = new Error(`attestation refused (${status}): ${json.error || 'no reason given'}`);
      err.aisRefused = true;
      throw err;
    }
    token = json.token;
    tokenExpiresMs = Date.parse(json.expiresAt);
    return token;
  }

  /** Current token, re-attesting when it is close enough to expiry to matter. */
  async function currentToken(nowMs) {
    const now = nowMs === undefined ? Date.now() : nowMs;
    if (token && tokenExpiresMs - renewMarginMs > now) return token;
    return attest();
  }

  /**
   * Ask whether this action is permitted. Returns the AIS verdict verbatim:
   * { outcome: 'allow' | 'deny' | 'escalate', reason }.
   *
   * Note that this returns rather than throws on a deny. The decision of what to
   * do about a deny belongs to the agent's own control flow, and a thrown
   * exception is too easy to swallow in a retry loop — which would turn a
   * refusal into an eventual success.
   */
  async function verify(action, params) {
    const tok = await currentToken();
    const signed = signRequest(privateKey, instanceId, action, params);
    const { status, json } = await post('/api/ais/verify', {
      tenantId, instanceId, token: tok, action, params,
      requestSignatureBase64: signed.signatureBase64, timestamp: signed.timestamp,
    });
    if (status !== 200) {
      // A check that did not complete is not permission. Fail closed.
      return { outcome: 'deny', reason: `verification unavailable (HTTP ${status})` };
    }
    return json;
  }

  /**
   * Run `fn` only if the AIS allows the action. This is the shape agents should
   * actually use: the permission check and the effect are one call, so there is
   * no window in which the code checked and then did something else.
   *
   * `escalate` does NOT run the function. A capability the policy marks
   * consequential needs a human decision recorded through /api/ais/override;
   * treating escalate as allow would erase the distinction the policy exists to
   * draw.
   */
  async function guarded(action, params, fn) {
    const verdict = await verify(action, params);
    if (verdict.outcome !== 'allow') {
      const err = new Error(`action "${action}" not permitted: ${verdict.outcome} — ${verdict.reason}`);
      err.aisVerdict = verdict;
      throw err;
    }
    return fn();
  }

  /** Verify a peer before accepting anything from it. `peerResponder` is however
   *  you talk to the peer; it receives the nonce and returns the peer's
   *  { instanceId, token, timestamp, signatureBase64 }. This instance signs the
   *  request too (signPeerVerification) — the AIS checks that proof before it
   *  looks at the peer's answer, and refuses an unsigned request outright. */
  async function verifyPeer(peerResponder) {
    const nonce = newNonce();
    const peer = await peerResponder(nonce);
    const proof = signPeerVerification(privateKey, instanceId, peer.instanceId, nonce);
    const { status, json } = await post('/api/ais/verify-peer', {
      tenantId,
      verifierInstanceId: instanceId,
      verifierTimestamp: proof.timestamp,
      verifierSignatureBase64: proof.signatureBase64,
      peerInstanceId: peer.instanceId,
      peerToken: peer.token,
      nonce,
      peerSignatureBase64: peer.signatureBase64,
      timestamp: peer.timestamp,
    });
    if (status !== 200) return { ok: false, reason: `peer verification unavailable (HTTP ${status})` };
    return json;
  }

  /** Answer a peer's challenge. Symmetric with verifyPeer — both agents run both
   *  halves for a genuinely mutual exchange. */
  async function respondToPeerChallenge(nonce) {
    const tok = await currentToken();
    const signed = signPeerChallenge(privateKey, instanceId, nonce);
    return { instanceId, token: tok, timestamp: signed.timestamp, signatureBase64: signed.signatureBase64 };
  }

  return {
    attest,
    currentToken,
    verify,
    guarded,
    verifyPeer,
    respondToPeerChallenge,
    /** Test/diagnostic seam — never log the private key, only whether one is held. */
    _state: () => ({ hasToken: Boolean(token), tokenExpiresMs }),
  };
}

module.exports = {
  generateIdentityKeys,
  paramsHash,
  canonicalRequest,
  signRequest,
  signAttestChallenge,
  signPeerChallenge,
  signPeerVerification,
  newNonce,
  createAgentIdentityClient,
  CANONICAL_SEPARATOR,
};
