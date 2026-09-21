# Agent Identity Service (AIS)

Zero-trust identity, attestation and per-action verification for AI agents.

## The problem this solves

Classic identity assumes the actor is a human, or a service account running fixed
code. An AI agent is neither. Its behaviour is decided at runtime by text it was
given, which means:

- an agent's **instructions are an attack surface**, and
- an agent's **tool calls are the blast radius**.

An agent under someone else's influence produces a perfectly ordinary
authentication record, an ordinary API call, an ordinary model invocation — and
then reaches for a tool it has never touched. A static API key cannot tell you
which agent instance made a request, whether that instance is still supposed to
exist, or whether the request came from the agent at all rather than from someone
who copied its key.

The AIS answers five questions continuously, per action:

| Question | How |
| --- | --- |
| Who or what is this agent? | Layered identity: type + instance + owner + session |
| Is it the authentic instance? | Ed25519 request signature against a registered public key |
| What may it do *right now*? | Least-privilege capabilities bound into a short-lived attestation |
| Has its integrity changed? | Policy-hash drift here; behavioural drift in the UEBA agent detectors |
| Can we revoke it instantly? | Per-instance and per-type revocation, effective on the next request |

## Identity model

Four layers, all bound into one record:

- **Type** — model family, version and tool configuration (`claude-sonnet-5/support-tools@v3`), optionally with a config or fine-tune hash.
- **Instance** — one running agent. Issued at spawn, holds its own key pair, expires.
- **Owner** — the human or service the agent acts for. Taken from the registering session, never from the request body, because the owner is the accountability link back to a person.
- **Session** — the task context the instance was spawned for.

## There are two agent identity systems. Which is this?

The dividing question is exactly one: **who generated the private key.**

| | In-process | External (this document) |
| --- | --- | --- |
| Modules | `server/aiAgent{Contract,Keys,Service,Policy,Gateway,Behavior}.ts` | `server/agentIdentityService.ts` |
| HTTP | `/api/ai-agent/*` | `/api/ais/*` |
| For | ExSIEM's own agents — the AI investigator | Agents in another process, host, or organisation |
| Key | ExSIEM mints it; the private half sits in a process-local map | The agent mints it; ExSIEM only ever sees the public half |
| A signature proves | the bytes came from that registered instance and not another module — non-repudiation across a **module** boundary | possession of a key ExSIEM has **never held** — authentication of the instance itself |

They are complementary, not duplicative. The in-process system is admirably plain
about its own ceiling: *"the private key lives in the SAME Node process as the
verifier … Separating those trust domains needs a key this process cannot mint."*
This system **is** that key — not because ExSIEM acquired an HSM, but because the
key is generated somewhere ExSIEM has no reach, and only its public half ever
arrives.

Neither system attests a runtime. See below, and see `ATTESTATION_SCOPE` in
`server/aiAgentContract.ts`, which states the same boundary in machine-readable
form for the in-process half.

### What it does **not** prove

Stated here rather than implied:

- **It does not attest the agent's runtime.** If the agent's host is compromised, the private key can be stolen and the thief signs valid requests. Secure key custody in an untrusted runtime is an open problem this does not solve. What you get instead is containment: every action is attributable to one instance, and one call stops it.
- **It does not detect a self-modifying agent by its outputs.** Policy-hash drift catches a *mutated grant*. It says nothing about a model that still holds its key and has been steered to misbehave — that is the behavioural detector's job, and behavioural attestation is a signal, not a proof.
- **It is a centralised AIS.** Cross-organisation identity without a single trusted authority is out of scope.
- **Replay suppression is per-worker.** ExSIEM runs a cluster; each worker keeps its own spent-signature set, so a replay landing on a different worker than the original is not caught by the cache. What still bounds it: the ±120 s skew window, the 5-minute attestation TTL, and the fact that every verify is audited. Within a worker the set is keyed on the decoded signature bytes, so re-encoding a captured signature does not evade it.

## The verification flow

Every step fails **closed**.

1. **Identity exists** — unknown instance denies.
2. **Liveness** — instance revoked, type revoked, or expired denies. Checked *before* any cryptographic work, so containment bites first and a revoked agent is told the reason a responder can act on.
3. **Attestation** — AIS-signed, unexpired, bound to this instance.
4. **Policy binding** — the attestation's policy hash must equal the hash of the instance's current grant. A mismatch is a mutated or stale grant; the service cannot tell which from the token alone, so it denies and reports rather than guessing.
5. **Request signature** — Ed25519 over the canonical request, within the skew window, not previously spent.
6. **Capability** — the action's capability must be granted. Granted-but-consequential escalates rather than allowing.

Outcome is `allow`, `deny` or `escalate`, always with a reason.

### The canonical request

Both sides must produce identical bytes or every signature fails:

```
instanceId | action | sha256(canonicalParamsJson) | timestampMs
```

The parameters travel with the `/verify` request and are hashed on **both**
sides; the signature is over the hash, so it binds the action to exactly those
arguments, and a gateway can recompute the same hash from what it received.

#### The canonical params JSON

Hashing the server's own re-serialisation of the parsed body — the original
contract, `sha256(JSON.stringify(params))` in insertion order — failed an honest
agent whenever a JSON round-trip changed the text: `{"amount":1.0,"note":"A"}`
arrives, Express parses it, and the server hashes `{"amount":1,"note":"A"}`. A
library that emits a space after each colon, or orders keys differently, could
never match at all. The contract is therefore a documented canonical form:

| Rule | Detail |
| --- | --- |
| Object keys | sorted at **every** depth, by UTF-16 code unit — plain `.sort()` with no comparator; the same order as Python's `sort_keys=True`, Go's map encoding and RFC 8785 |
| Whitespace | none |
| Arrays | in the order given |
| Strings | JSON escapes for `"`, `\` and control characters; non-ASCII left unescaped |
| Numbers | ECMAScript `JSON.stringify` form — shortest round-trip, so `1.0` is `1` and `1e21` is `1e+21` |
| `null`, `true`, `false` | as themselves |

The reference implementation is `canonicalParamsJson()` in
`server/agentIdentityService.ts`. In Python:

```python
import hashlib, json
text = json.dumps(params, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
params_hash = hashlib.sha256(text.encode("utf-8")).hexdigest()
```

Numbers are the one variable hashing a parsed value cannot remove: Python
renders `1.0` as `1.0` where ECMAScript renders `1`. Send integral values as
integers and the two agree; if a parameter must be a float, avoid integral
floats or normalise them before hashing.

#### Transition: the legacy form is still accepted

`agent/exsiem-agentid.js` as shipped still signs the legacy form —
`sha256(JSON.stringify(params))` in insertion order. The server accepts
**both**: it tries the canonical hash first and the legacy one second. An allow
that matched the legacy form carries ` [legacy params hash]` in its audit
reason, which is how an operator finds the agents still on the old contract.
Once no verify has matched the legacy form for a release cycle, remove
`legacyParamsHashOf` from the server and the second candidate from
`verifyRequest`. An agent on any other library should sign the canonical form
from the start.

#### Signature encoding

`requestSignatureBase64` (and `signatureBase64` on `/attest`,
`verifierSignatureBase64` and `peerSignatureBase64` on `/verify-peer`) is the
64-byte Ed25519 signature in
standard base64 **with** padding, exactly as `Buffer#toString('base64')` or
Python's `base64.b64encode` produce it. The server rejects a signature whose
base64 does not round-trip to the same text, and keys single-use suppression on
the decoded bytes. Node's decoder ignores padding, whitespace and characters
outside the alphabet; keyed on the text, a captured signature re-sent with its
padding stripped or a space inserted decoded to the same bytes, verified, and
looked new to the cache every time.

## Capabilities

Explicitly granted and revocable — never ambient. Each carries a minimum outcome
tier, so routine authority is allowed and consequential authority still steps up:

| Tier | Capabilities |
| --- | --- |
| `allow` | `read_data`, `search`, `call_tool`, `send_message` |
| `escalate` | `execute_code`, `write_data`, `delete_data`, `transfer_funds`, `modify_policy`, `spawn_agent` |

An unknown capability is **refused with a reason**, not silently dropped — a
silently dropped capability is how an agent ends up believing it can do something
it cannot. An action with no explicit mapping requires a grant of exactly that
name; there is no permissive default, so a new action cannot slip in under an
unrelated capability.

### Known gap: there are two ways to express authority

The in-process system has a full declarative policy engine
(`server/aiAgentPolicy.ts`) that can say things like *"block_ip is admin-only, and
in tenant X never against 10.20.0.0/16"*. External agents get this simpler
capability-tier model instead, so an operator has two places to look.

Unifying them is worth doing and is not a small change. `evaluatePolicy()`
default-**denies** when no rule matches, which is correct for the investigator —
its action catalogue is known and covered by the default rule set — but external
agents use arbitrary action names, so routing them through it unchanged would
deny every action no rule happens to mention. The likely shape is that the
cryptographically-bound capability grant stays the primary authority (it is
already least-privilege and default-deny) and policy becomes a veto layer that
can only ever narrow. That needs a policy-engine mode distinguishing "no opinion"
from "deny", which is a semantic change to a heavily-pinned module and deserves
its own design pass.

## API

Two authentication models, and the split is the design.

### Human-authenticated — acts of authority

An agent must never be able to grant itself capabilities, un-revoke itself, or
approve its own escalation. These routes are simply not reachable with an agent's
credentials, which is structural rather than a check that could be forgotten.

| Route | Role | Purpose |
| --- | --- | --- |
| `POST /api/ais/register` | analyst | Register an instance; owner comes from the session |
| `POST /api/ais/revoke` | analyst | Revoke one instance |
| `POST /api/ais/revoke-type` | admin | Revoke every instance of a type at once |
| `POST /api/ais/revoke-principal` | admin | Revoke every agent a principal owns — a standing record that also covers agents registered later |
| `POST /api/ais/restore-principal` | admin | Lift a principal revocation (audited) |
| `GET /api/ais/principal-revocations` | any | Principals currently under revocation |
| `POST /api/ais/override` | analyst | Record an attributed, justified human decision |
| `GET /api/ais/status/:instanceId` | any | Current state, including *why* it is not live |
| `GET /api/ais/identities` | any | Registered instances for the tenant |
| `GET /api/ais/pubkey` | any | AIS public key + protocol parameters |

### Signature-authenticated — acts of use

Called by agents that live outside ExSIEM's session world. Requiring a browser
session here would defeat the point; the signature *is* the authentication.
Rate-limited independently, because they are high-frequency by design but are
also the only surface here reachable without a session.

| Route | Purpose |
| --- | --- |
| `POST /api/ais/attest` | Exchange proof of key possession for a short-lived token |
| `POST /api/ais/verify` | Per-action verdict: allow / deny / escalate |
| `POST /api/ais/verify-peer` | Agent A verifies agent B against a challenge A chose; A signs the request with its own key |

`/verify` always returns HTTP 200 with the verdict in the body. A deny is a
successful check that returned "no"; collapsing it into an HTTP error would lose
the distinction between *denied* and *the check itself broke* — exactly the
distinction a fail-closed gateway needs.

**One wire message for every refusal before the caller has proved its key.**
`/attest` returns 403, and `/verify` and `/verify-peer` return their refusal,
with the same fixed text — `refused: the instance, its attestation or its
signature did not verify (the reason is in the ExSIEM audit record)` — whether
the instance is unknown, revoked or expired, its token bad, or its signature
wrong. The routes used to echo the service's precise reason, so a caller could
tell "unknown instance" from "instance revoked: …" and enumerate which ids were
registered and live; `/verify` also returned the agent type and owner on those
denials. The precise reason now lives only in the audit record — every refusal
is emitted, including a revoked agent's attempt to re-attest, which fires the
*Revoked AI Agent Continued to Act* rule — and in the server log. Once a caller
has proved key possession, `/verify` reports its verdict in full: an agent that
lacks a capability is told which one. On `/verify-peer` the caller's proof is
the **verifier's** signature (see Mutual verification); the peer's answer is
evidence about the peer, not authentication of the caller, and every refusal
on that route is the generic message.

An honest agent that is refused should stop and ask its operator, who has
`GET /api/ais/status/:instanceId` and the audit trail.

## Spawn-time hook (agent side)

`agent/exsiem-agentid.js` (CommonJS, ships to any runtime):

```js
const ais = require('./exsiem-agentid.js');

// At spawn — the private key never leaves this process and is never written.
const { privateKey, publicKeyBase64 } = ais.generateIdentityKeys();

// The SPAWNER registers, using a human's credentials, and returns instanceId.

const client = ais.createAgentIdentityClient({
  baseUrl: 'https://siem.corp.example',
  tenantId, instanceId, privateKey,
});

// The shape agents should actually use: the check and the effect are one call,
// so there is no window in which the code checked and then did something else.
await client.guarded('read_data', { doc: 42 }, async () => readDoc(42));
```

`guarded()` runs the function only on `allow`. An `escalate` throws — treating it
as allow would erase the distinction the policy exists to draw. A consequential
action needs a human decision recorded through `/api/ais/override`.

## Mutual verification

When agents talk to each other, one-directional trust is the whole problem:
agent A accepting instructions from "agent B" without checking is exactly the
channel an attacker uses to steer B's peers. So B proves itself the same way it
proves itself to a gateway — a live identity, a valid attestation, and a
signature over a **challenge A chose**. A nonce the peer could predict is not a
challenge, and an answer to a different nonce is what a captured transcript
contains.

On success A receives B's type, owner and capability set, so A can apply its own
policy. Knowing a peer is authentic is not the same as agreeing to what it asks
for. A revoked agent cannot use this route to keep enumerating its peers.

### Both parties sign

That answer names B's owner and grant, so *who may ask* matters. The route used
to check only that `verifierInstanceId` named a live instance — and an instance
id is not a secret; it is returned at registration and printed in every audit
line. Anyone who obtained B's fresh challenge answer (a compromised transport,
a peer tricked into answering the wrong challenger) could call the route as any
live verifier and read B's grant. So A signs the request too, and the AIS
checks A's proof **before** it looks B up: an unproven caller does not learn
whether B's id exists.

`POST /api/ais/verify-peer` body:

| Field | Produced by | Meaning |
| --- | --- | --- |
| `tenantId` | A | tenant both instances are registered in |
| `verifierInstanceId` | A | A's instance id |
| `verifierTimestamp` | A | ms epoch A signed at |
| `verifierSignatureBase64` | A | A's proof, with A's key (below) |
| `peerInstanceId` | B | B's instance id |
| `peerToken` | B | B's current attestation |
| `nonce` | A | the challenge A chose (at least 8 characters; the SDK uses 32 random bytes) |
| `timestamp` | B | ms epoch B answered at |
| `peerSignatureBase64` | B | B's answer, with B's key (below) |

The two signatures are over the ordinary canonical request form:

```
A signs:  verifierInstanceId | verify_peer | sha256({"nonce":"<nonce>","peerInstanceId":"<peerInstanceId>"}) | verifierTimestamp
B signs:  peerInstanceId     | peer_attest | sha256(<nonce>)                                                   | timestamp
```

A's params are `{ nonce, peerInstanceId }` in canonical form — those two keys
are already in sorted order, so `JSON.stringify` of that object *is* the
canonical text. Binding both means a captured proof cannot be re-aimed at
another peer or reused for another challenge. It is checked against A's
registered key with the same ±120 s skew window and single-use rule as a
`/verify` request signature, and only the canonical params form is accepted:
this contract is new, so there is no legacy spelling to carry. Neither
`verify_peer` nor `peer_attest` is a grantable capability, so either signature
presented to `/verify` as an action would authenticate and then deny.

A refusal on this route — A unknown, revoked or expired; A's proof absent,
wrong, stale or replayed; or any of B's checks failing — is the one generic
wire message. A's proof being *absent* is deliberately not a 400: B's fields
are body shape and a missing one is named, but A's proof is A's
authentication, and a caller that omits it has proved exactly as much as one
that signs with the wrong key. The audit record carries the real reason
(`verifier did not prove key possession: …`), attributed to A's instance.

`agent/exsiem-agentid.js` is the only client of this route; its `verifyPeer()`
signs, via the exported `signPeerVerification(privateKey, instanceId,
peerInstanceId, nonce)`. There is no unsigned transition period: an agent still
running an older copy of the SDK is refused with the generic message, and its
operator finds `verifier did not prove key possession` in the audit trail.

## Human override

An override is **not a grant**. It authorises one action and does not widen the
capability set or change the policy hash; an agent that needs a capability
standing should be re-registered with it, which changes the hash and is visible.

It is refused unless it names the approving human *and* carries a justification.
"Someone approved it" is not an audit record.

## Detection

Every decision is emitted as an AI-platform log event (stored category `ai_platform`
— the canonical spelling every category takes on its way into the store), so the identity layer is
itself a detection surface and the existing AI rules and behavioural detectors
cover it with no extra wiring. An audit failure never converts a fail-closed deny
into a crash.

Eight shipped rules (`exsiem-ai-0060`–`0067`) read this audit:

| Rule | Severity | Fires on |
| --- | --- | --- |
| Revoked AI Agent Continued to Act | critical | Containment is not holding |
| AI Agent Request Signature Failed to Verify | high | Impersonation, or a one-sided key rotation |
| AI Agent Request Signature Replayed | high | A captured request re-sent |
| Attestation No Longer Matches Its Grant | high | Mutated or stale grant |
| Repeatedly Reached for Ungranted Capabilities | medium | Boundary probing (threshold 5 / 15 min) |
| AI Agent Type Revoked | high | Largest containment action — must never be invisible |
| Peer Verification Refused | high | Agent-to-agent impersonation |
| Human Approved a Consequential Action | medium | Review trail for the one path around a grant |

These are unusually high-precision, and it is worth being clear why. A prompt-
injection detector is inferential — it looks at what an agent did and reasons
about whether that was normal. These are not: *signature does not verify* is a
cryptographic fact, and so is *already been used*. There is no benign
interpretation to weigh, which is why they carry these severities with no
threshold to soften them. The one place judgement enters is clock skew, which
produces a deliberately distinct denial so it is not mistaken for tampering.

## Configuration

The AIS signs attestations with its own Ed25519 key **derived** from
`SESSION_SECRET` (or `FIELD_ENCRYPTION_KEY`) rather than stored. There is no
additional secret to manage, the AIS key rotates when the server secret rotates,
and any external verifier can fetch the public key from `/api/ais/pubkey` and
check an ExSIEM-issued token offline. The key pair is derived once per process,
on first use, and reused for every token issued and verified; rotating the
secret takes effect on restart. Signing fails loudly if no secret is set — an
attacker who can predict the signing seed can mint attestations.

| Parameter | Default | Rationale |
| --- | --- | --- |
| Attestation TTL | 300 s | Minutes, by design: a short token keeps the compromise window small and forces frequent re-attestation, which re-checks revocation each time |
| Identity TTL | 24 h (max 7 d) | An agent instance is not a standing service account |
| Request skew | ±120 s | A signed timestamp that is never checked is decoration |

Tables: `agent_identities`, `agent_type_revocations`
(`migrations/0016_agent_identity_service.sql`) and `agent_principal_revocations`
(`migrations/0017_agent_principal_revocations.sql`).

## Tests

`tests/agent-identity.test.ts` — 106 assertions, live against PostgreSQL. The
happy path is one case; the rest is everything that must *not* work, each
asserted with its **reason**, because a service that denies everything for the
wrong reason passes a boolean check and is useless in an investigation. It also
mounts the real router to assert that unknown, live and revoked instances get
byte-identical refusals on the wire, that a re-spelled signature is still a
replay, that both params-hash forms verify end to end, that the verifier on
`/verify-peer` must sign (unsigned, wrongly signed, re-aimed, stale and
replayed proofs are refused; the SDK client's actual wire body is accepted),
and that the AIS key pair is derived once. `tests/ais-http-surface.test.ts`
covers the authentication split between the two halves of the API and the
same verify-peer cases as the wire sees them.

Its last section is the one that matters most over time: it takes the messages
the service **actually emits** and runs the shipped rule regexes against them.
The service and the rules live in different files and would otherwise drift
silently — a reworded reason string turns a critical rule into permanent
non-coverage with nothing failing. A rule that cannot fire is not coverage.
