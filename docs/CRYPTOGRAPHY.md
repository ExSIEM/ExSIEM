# Cryptography and post-quantum readiness

What ExSIEM encrypts and signs with, which of it a large quantum computer would
break, and what is done about it. `tests/post-quantum-key-exchange.test.ts`
holds the parts that can be held from the source tree.

## In short

| Concern | Status |
|---|---|
| **Traffic recorded today, decrypted later** ("harvest now, decrypt later") | Covered wherever the TLS library offers the hybrid key exchange **X25519MLKEM768** — see [Key exchange](#key-exchange-tls). |
| **Data at rest** (field encryption, archives) | AES-256-GCM. Not meaningfully weakened by a quantum computer. |
| **Passwords and API keys** | bcrypt and SHA-256-based hashes. Not meaningfully weakened. |
| **Signatures** (agent instructions, licences, releases) | Classical (Ed25519, ECDSA, RSA). Forging one needs a quantum computer *at the time*, so there is no recording risk; the migration plan is [below](#signatures-migration-plan). |

## Key exchange (TLS)

The hybrid group **X25519MLKEM768** combines ML-KEM-768 (NIST **FIPS 203**) with
X25519: a session is safe unless *both* are broken. It is the group browsers,
Cloudflare and the major TLS libraries enable by default.

ExSIEM sets **no TLS group list anywhere** — no `ecdhCurve`, `ssl_ecdh_curve`,
`CurvePreferences` or Caddy `curves`. Each TLS endpoint therefore uses its
library's default, which offers the hybrid first wherever the library supports it.
The gate fails if a pinned list without it is ever added, because that would
switch it off silently.

| Where TLS ends | Post-quantum? | Why |
|---|---|---|
| **Node.js** — the Beats receiver, a server run without a proxy, every outbound connection (threat feeds, AI providers, webhooks, integrations) | **Yes on Node 22.20+** | 22.20.0 is the first Node 22 built on OpenSSL 3.5 (22.19.0 ships 3.0.17). `package.json` requires `>=22.20.0`. A distribution's Node may link the *system* OpenSSL instead, so the server logs what it actually got at boot: `TLS key exchange: hybrid post-quantum (X25519MLKEM768) …` or `classical only …`. |
| **nginx** in front of a standard `install.sh` install (what browsers reach) | **Depends on the host's OpenSSL** | nginx uses the system OpenSSL's default groups. OpenSSL **3.5+** offers the hybrid; **Ubuntu 22.04 and 24.04 ship 3.0, which cannot**. On the RHEL family the system crypto policy decides (newer releases include it). The installer probes port 443 after setup and prints which one browsers get. ExSIEM does not pin a list on RHEL, because that would override the administrator's crypto policy. |
| **Caddy** (`deploy/docker-compose.tls.yml`) | Yes in current Caddy 2 releases | Go's `crypto/tls` enables the hybrid by default from Go 1.24. |
| **go-processor, kernel-telemetry add-ons** (Go 1.25+) | Yes | Same Go default; ExSIEM sets only `MinVersion`. |
| **Windows agent executable** | **Yes** | It embeds the Node v22.23.4 runtime (`NODE_DIST_VERSION`, OpenSSL 3.5), the same version `install.sh` installs. Its two halves — a blob built by the server's Linux Node and nodejs.org's win-x64 `node.exe` — must be the same version or it segfaults at launch, so `.github/workflows/agent-exe-on-windows.yml` builds it exactly as a server does and runs it on Windows. |
| **The PostgreSQL connection** | Local socket or loopback on a standard install | When remote, it uses libpq's / node-postgres' OpenSSL, under the rules above. |

### Measured

The installer's report on the CI lanes that install on real VMs (ExSIEM/ExSIEM
commit 17d0aba, Node v22.23.5 on every host):

| Host | System OpenSSL | Browsers get |
|---|---|---|
| Ubuntu 26.04 LTS | 3.5.5 | **hybrid** X25519MLKEM768 |
| Ubuntu 24.04 LTS | 3.0.13 | classical |
| Ubuntu 22.04 LTS | 3.0.2 | classical |
| Rocky Linux 10, AlmaLinux 10 | 3.5.9 | **hybrid** X25519MLKEM768 |
| Rocky Linux 9, AlmaLinux 9 | 3.5.9 | classical: the library supports the group, but the RHEL 9 system crypto policy does not offer it |

What the RHEL family's crypto subpolicies do, measured on the same lane
(installer-rhel.yml, its last step) by applying each one and probing OpenSSL:

| Host | Policy | Browsers get |
|---|---|---|
| Rocky Linux 9.9, AlmaLinux 9.9 | `DEFAULT` | classical |
| Rocky Linux 9.9, AlmaLinux 9.9 | `DEFAULT:PQ` | **hybrid** X25519MLKEM768 |
| Rocky Linux 10.3, AlmaLinux 10.3 | `DEFAULT` | **hybrid** X25519MLKEM768 |
| Rocky Linux 10.3, AlmaLinux 10.3 | `DEFAULT:NO-PQ` | classical |

On every one of these hosts the ExSIEM server's own TLS is hybrid, because Node
22.23.5 brings its own OpenSSL 3.5.9.

### Checking a running install

- **The server's own TLS:** the boot log line `TLS key exchange: …`.
- **The HTTPS front door:** from a host with OpenSSL 3.5+:
  `openssl s_client -connect <host>:443 -groups X25519MLKEM768 </dev/null`.
  It completes the handshake only if the hybrid is negotiated. In a browser,
  the security panel shows `X25519MLKEM768` as the key exchange.
- **Turning the hybrid on for browsers on RHEL 9** (Rocky, AlmaLinux, Red Hat
  9.x): `sudo update-crypto-policies --set DEFAULT:PQ && sudo systemctl restart nginx`
  (keep any subpolicies you already use: `FIPS:OSPP` becomes `FIPS:OSPP:PQ`).
  This changes the crypto policy for the whole host — SSH and every other TLS
  service included — so the installer prints the command, with your current
  policy filled in, and leaves the decision to you. Measured above.
- **Moving an Ubuntu 24.04 host to the hybrid** means an OpenSSL 3.5 nginx. In
  practice that means waiting for, or moving to, a release that ships OpenSSL 3.5
  rather than replacing the system library.

## Data at rest and hashing

| Use | Primitive | Quantum impact |
|---|---|---|
| Encrypted fields and stored secrets (`FIELD_ENCRYPTION_KEY`), encrypted log storage | AES-256-GCM | Grover's algorithm at most halves the effective key length; 256-bit keys keep a 128-bit margin. |
| Sessions, signed cookies, webhooks, legacy manifest MACs | HMAC-SHA-256 | Same margin. |
| Passwords, one-time tokens | bcrypt, scrypt | Unaffected in practice. |
| TOTP second factor | HMAC-SHA-1 (RFC 6238) | The standard; HMAC-SHA-1 is not broken by quantum attacks. |
| Vendor APIs that dictate their own scheme (some EDR collectors HMAC-SHA-1, a mailbox provider's RS256 JWT) | As the vendor requires | Moves when the vendor moves. |

## Signatures: migration plan

Today:

| What is signed | Scheme | Verified by |
|---|---|---|
| Instructions to agents — upgrade manifest, add-on manifest, active-response actions (`server/agentSigning.ts`) | **Ed25519** | every agent |
| Agent identity and AI-agent instance keys | Ed25519 | the server |
| Licence files (`server/licenseService.ts`) | Ed25519 | the server |
| Release files and add-ons (`SHA256SUMS`, add-on manifest) | cosign keyless (Sigstore), ECDSA P-256 | installers, agents, operators |
| Windows MSI | Authenticode, the deploying organisation's RSA certificate | Windows |

**Target: hybrid Ed25519 + ML-DSA-65 (NIST FIPS 204).** Each artifact carries
both signatures and a verifier requires both. It is as strong as today's Ed25519
if ML-DSA is ever weakened, and safe against quantum forgery once ML-DSA is in.

Why ML-DSA rather than **FN-DSA** (Falcon, FIPS 206):

- **NIST's primary general-purpose signature is ML-DSA.** FN-DSA is for where
  signature size dominates: its signatures are about 666 bytes, against 2.4 KB
  for ML-DSA-44 and 3.3 KB for ML-DSA-65. ExSIEM signs manifests, actions and
  licences, where a few kilobytes cost nothing.
- **FN-DSA signing needs floating-point Gaussian sampling**, which is hard to make
  constant-time. A careless implementation leaks the private key through timing.
  ExSIEM signs on servers and in CI, so it would carry that risk.
- **Neither OpenSSL nor Node offers FN-DSA**, so using it would put a third-party
  library on the signing path.

FN-DSA is worth revisiting only if signature size ever becomes the constraint.

**Order of work**, each step held by a test before the next:

1. **Agent instructions** — this has the highest value, because a forged upgrade
   manifest runs code on every endpoint. It needs ML-DSA in the agent's runtime.
   Node 22's `crypto` does not expose ML-DSA yet: `generateKeyPairSync("ml-dsa-65")`
   is refused on 22.23.5, even with OpenSSL 3.5.9 underneath. So this waits on a
   Node line that exposes it; the Windows agent runtime already follows the pin
   and is proved on Windows on every change to it.
   Agents verify both signatures once they understand the new one; older agents
   keep verifying Ed25519.
2. **Licences** — the same hybrid, verified by the server only.
3. **Release files and add-ons** — when Sigstore offers a post-quantum signature.
4. **Windows MSI** — when Authenticode and the code-signing CAs support a
   post-quantum scheme. This is outside ExSIEM's control.

## Version floor, in one place

| Component | Minimum for post-quantum TLS | Where it is enforced |
|---|---|---|
| Node.js | 22.20.0 | `package.json` `engines.node`; `install.sh` replaces an older distribution Node with the checksummed nodejs.org build (v22.23.4) |
| System OpenSSL (for nginx) | 3.5 | reported by `install.sh`, not enforced |
| Go | 1.24 | the `go` lines of each `go.mod` (1.25 and later) |
