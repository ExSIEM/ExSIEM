/**
 * Pinned-key decision for the server's Ed25519 signing key.
 *
 * The agent pins the server's public key (agent-config.json `serverSigningKey`)
 * and verifies every manifest, action and live query under it. Until this
 * module the pin could only change by editing the file or reinstalling, so
 * rotating the server's key meant touching every endpoint by hand — which in
 * practice meant the key was never rotated.
 *
 * KEY CONTINUITY. A server in a rotation window offers its NEW key together
 * with a `continuity` block: the id of the PREVIOUS key and a signature the
 * previous private key made over a canonical string that binds the new key.
 * An agent that pins the previous key can therefore verify — with the key it
 * already trusts, over TLS with its own credential — that whoever holds the
 * old private key vouches for the new one, and rotate its pin. Nothing else
 * moves a pin: an offer with no continuity, continuity for some other key, or
 * a signature that does not verify under the pinned key is refused exactly as
 * before, because from here a rotated server and an impersonator look the
 * same and only the old key can tell them apart.
 *
 * ONE SPELLING. `continuityCanonical` is the string the server signs and the
 * agent verifies; server/agentSigning.ts requires THIS module for it rather
 * than carrying a copy, so the two cannot drift.
 *
 * Pure: no I/O, no state, never throws. The caller (adoptServerIdentity in
 * exsiem-agent.js) persists, rebaselines and reports according to `action`.
 *
 * #StumpIndustriesLLC;)
 */

const { isEd25519PublicKey, signingKeyIdOf, verifyEd25519Signature } = require("./exsiem-selfupdate");

/** Version-tagged prefix of the continuity string. Changing it invalidates
 *  every continuity signature in flight — a rotation of the rotation. */
const CONTINUITY_CANONICAL_PREFIX = "exsiem-agent-signing-continuity-v1";

/**
 * The string the PREVIOUS private key signs to vouch for a new key:
 * `exsiem-agent-signing-continuity-v1|<newKeyId>|<newPublicKeyBase64>`.
 * The id is bound beside the key bytes so a descriptor cannot claim one id
 * while carrying another key.
 */
function continuityCanonical(keyId, publicKeyBase64) {
  return `${CONTINUITY_CANONICAL_PREFIX}|${keyId}|${publicKeyBase64}`;
}

/**
 * Decide what to do with the signing key a register/heartbeat answer offers.
 *
 * @param {{ pinned?: string|null, offered?: { publicKey?: unknown, continuity?: unknown }|null }} input
 *   `pinned` is agent-config.json's serverSigningKey (or nothing); `offered` is
 *   the descriptor the server sent ({ publicKey, keyId, algorithm, continuity? }).
 * @returns {{ action: "pin"|"keep"|"rotate"|"refuse", reason: string, offeredKeyId: string|null, pinnedKeyId: string|null }}
 *   pin     — nothing pinned yet and the offer is a valid key: trust on first use
 *   keep    — the offer is the pinned key
 *   rotate  — a different key whose continuity block names the pinned key AND
 *             whose signature verifies under the pinned key over the canonical
 *             string for the offered key
 *   refuse  — anything else; `reason` says which rule failed
 */
function evaluateOfferedKey(input) {
  const { pinned, offered } = input || {};
  const pinnedKey = typeof pinned === "string" && pinned ? pinned : null;
  const pinnedKeyId = pinnedKey ? signingKeyIdOf(pinnedKey) : null;
  const offeredKey = offered && typeof offered === "object" && typeof offered.publicKey === "string" && offered.publicKey
    ? offered.publicKey
    : null;
  const offeredKeyId = offeredKey ? signingKeyIdOf(offeredKey) : null;
  const verdict = (action, reason) => ({ action, reason, offeredKeyId, pinnedKeyId });

  if (!offeredKey || !isEd25519PublicKey(offeredKey)) return verdict("refuse", "offered-key-invalid");
  if (!pinnedKey) return verdict("pin", "no-pin");
  if (offeredKey === pinnedKey) return verdict("keep", "same-key");
  // A pin that is not a usable key cannot vouch for anything; the startup
  // banner already tells the operator to fix or remove it.
  if (!isEd25519PublicKey(pinnedKey)) return verdict("refuse", "pinned-key-invalid");

  const continuity = offered.continuity;
  if (continuity === undefined || continuity === null) return verdict("refuse", "no-continuity");
  if (typeof continuity !== "object" || typeof continuity.previousKeyId !== "string" || !continuity.previousKeyId
    || typeof continuity.signature !== "string" || !continuity.signature) {
    return verdict("refuse", "continuity-malformed");
  }
  if (continuity.previousKeyId !== pinnedKeyId) return verdict("refuse", "continuity-for-another-key");
  // The canonical string is built from the OFFERED key bytes and the id the
  // agent computes from them — never from the descriptor's own `keyId` claim.
  if (!verifyEd25519Signature(continuityCanonical(offeredKeyId, offeredKey), continuity.signature, pinnedKey)) {
    return verdict("refuse", "continuity-signature-invalid");
  }
  return verdict("rotate", "continuity-verified");
}

module.exports = { CONTINUITY_CANONICAL_PREFIX, continuityCanonical, evaluateOfferedKey };
