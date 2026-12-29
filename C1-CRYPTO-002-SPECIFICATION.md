# C1-CRYPTO-002 — Post-Quantum Identity and Secure Handshake

**Status:** DRAFT / specification and provider contracts only  
**Version:** 0.1.0  
**Parent:** C1-CRYPTO-001  
**Production status:** NOT APPROVED

## 1. Purpose and security boundary

Define an authenticated, downgrade-resistant, replay-resistant session establishment protocol for Civilisation.One nodes. The protocol binds cryptographic peer identity, key establishment, negotiated algorithms, protocol version, roles, authorization context and transcript into one authenticated exchange.

The protocol MUST fail closed. No session is usable until both peers have authenticated the complete transcript and derived identical session secrets. A successful key encapsulation alone is not peer authentication.

Threats in scope: passive interception, active MITM, replay, message reordering, transcript substitution, downgrade, unknown-key-share, cross-protocol confusion, malformed encodings, key compromise and partial handshake state.

Out of scope for this draft: production key custody, certificate authority operations, revocation infrastructure, group messaging, anonymity, ZK proofs, traffic-analysis resistance, and formal proof of the complete protocol.

## 2. Algorithm profile

The initial target profile is:
- KEM: ML-KEM-768 (FIPS 203).
- Identity signature: ML-DSA-65 (FIPS 204).
- Hash: SHA3-256 (FIPS 202).
- KDF: HKDF-SHA-384 (RFC 5869 with SHA-384), or a separately reviewed SHA3-based KDF profile. The profile MUST be fixed by protocol version; peers MUST NOT silently substitute.
- AEAD: AES-256-GCM (NIST SP 800-38D), with unique 96-bit nonce per key.
- Encoding: the current scaffold uses the repository's deterministic JSON subset. This is NOT RFC 8785 JCS and is not yet a frozen wire encoding. Production protocol messages MUST migrate to a formally specified canonical encoding under a versioned profile before interoperability or production claims.

Algorithm identifiers are exact, versioned constants. Hybrid classical/PQ algorithms may be added only through a new profile with an explicit combiner specification and test vectors. No "try whatever works" negotiation is permitted.

## 3. Identity model

An identity is a signed binding:
`Identity = (subject, publicKey, keyId, role, validity, issuer, policyVersion)`.

The identity verifier MUST validate:
1. issuer trust chain against configured trust anchors;
2. signature over canonical identity payload;
3. validity interval using trusted time policy;
4. key usage and algorithm constraints;
5. revocation status according to the deployment's declared freshness policy;
6. role and authorization scope for the requested service.

A key identifier is a collision-resistant digest of the canonical public-key descriptor, not a user-chosen label. Identity validity does not itself grant application permissions.

## 4. Handshake transcript

Let `C` be the client and `S` the server. All messages carry `protocol_id`, `version`, `suite_id`, fresh random nonce and explicit role.

1. ClientHello: supported exact profiles, client nonce, ephemeral ML-KEM public key, client identity reference, requested service and fresh session identifier.
2. ServerHello: selected profile, server nonce, server ephemeral ML-KEM encapsulation ciphertext, server identity descriptor and server signature.
3. ClientAuth: client signature over the full transcript through ServerHello.
4. ServerFinished: server MAC over the full transcript and key-confirmation context.
5. ClientFinished: client MAC over the full transcript and key-confirmation context.

The scaffold now defines a deterministic transcript byte encoder in `src/crypto002/transcript.ts` and a fail-closed state guard in `src/crypto002/handshake-state.ts`. These are partial protocol utilities, not a complete network handshake. The exact wire encoding, identity transport, signature coverage, key schedule lengths, Finished MAC construction, replay-cache semantics and timeout policy MUST be frozen before interoperable implementation.

Let the transcript hash be:
[
TH = SHA3	ext{-}256(	ext{"C1-CRYPTO-002/TRANSCRIPT/v1"} parallel JCS(m_1) parallel cdots parallel JCS(m_n)).
]
Length-prefixing MUST be used if the encoding is ever changed from self-delimiting canonical objects.

The KEM shared secret is `ss`. Derive:
[
PRK = HKDF	ext{-}Extract(salt=H(n_C parallel n_S parallel TH), IKM=ss)
]
[
K_{c2s},K_{s2c},IV_{c2s},IV_{s2c},K_{finish} =
HKDF	ext{-}Expand(PRK, info=JCS(protocol,version,suite,roles,identities,TH), L).
]
Distinct labels MUST be used for every output. The implementation must specify exact lengths and encoding in the final wire profile.

The signatures authenticate identities and transcript. Finished MACs prove possession of the derived secret and bind the key exchange to the authenticated transcript. A session is not established before both Finished checks pass.

## 5. Required invariants

- **I1 — Authentication:** both peers authenticate the peer identity and all handshake messages relevant to session establishment.
- **I2 — Transcript binding:** any change to role, identity, suite, version, service, nonce or KEM payload changes the transcript and causes authentication failure.
- **I3 — Downgrade resistance:** selected suite must be in the client's offered set and server signature covers the complete offer and selection.
- **I4 — Replay resistance:** fresh nonces and session identifiers are checked; duplicate handshakes are rejected within a defined replay-cache window.
- **I5 — Key separation:** traffic directions, Finished MACs and protocol versions use distinct KDF labels.
- **I6 — No early data:** application data is rejected until the handshake state is ESTABLISHED.
- **I7 — Fail closed:** malformed, expired, revoked, unauthorized, unsupported or cryptographically invalid inputs terminate the handshake without fallback.
- **I8 — Secret hygiene:** shared secrets and derived keys are not logged, serialized into audit events or returned from public diagnostics.
- **I9 — Role binding:** client and server identities and roles are included in the transcript and KDF context.
- **I10 — Algorithm agility:** agility means explicit versioned profiles, not runtime silent downgrade.

## 6. State machine

`NEW -> HELLO_SENT/HELLO_RECEIVED -> PEER_AUTHENTICATED -> KEY_DERIVED -> FINISHED_VERIFIED -> ESTABLISHED`.

Any error transitions to `FAILED`. `FAILED` is terminal. A timeout also fails closed. State transitions are monotonic; duplicate or out-of-order messages are rejected. There is no transition from FAILED to ESTABLISHED.

## 7. Implementation contracts

The provider boundary in `src/crypto002/contracts.ts` defines interfaces. An experimental adapter for `@noble/post-quantum` 0.8.1 exists in `src/crypto002/noble-provider.experimental.ts` for ML-KEM-768 and ML-DSA-65. It is explicitly NOT production-approved: the upstream JavaScript implementation is not constant-time and independent audit status has not been established. It is used only for experimental integration tests.

Provider implementations MUST:
- validate public/private key lengths and encodings against the selected standard;
- reject non-canonical or oversized input before expensive cryptographic work;
- use OS-backed cryptographic randomness;
- expose no deterministic production randomness hook;
- zeroize secret buffers where the runtime and library permit, while documenting limits;
- map all invalid authentication outcomes to a generic external failure;
- avoid secret-bearing exceptions, logs and telemetry.

## 8. Required automated tests before implementation approval

1. Official FIPS known-answer tests for ML-KEM-768 and ML-DSA-65.
2. SHA3-256 and HKDF-SHA-384 known-answer tests.
3. AES-256-GCM NIST vectors, nonce misuse controls and tamper rejection.
4. Transcript mutation matrix: each field changed independently must fail.
5. Offer/selection downgrade tests.
6. Replay, duplicate, reordered and cross-session message tests.
7. Unknown-key-share and role-confusion tests.
8. Expired, revoked, wrong-issuer and wrong-role identity tests.
9. Malformed, truncated, oversized and non-canonical serialization tests.
10. Fuzzing and differential tests across at least two independent implementations where available.
11. Interoperability vectors with exact serialized messages and derived outputs.
12. Independent cryptographic review before production deployment.

## 9. Acceptance criteria

C1-CRYPTO-002 is not implementation-complete until all required tests pass against a reviewed cryptographic provider, two independent implementations interoperate, protocol serialization and key schedule are frozen, replay-cache semantics are specified, and an independent security review has no unresolved critical/high findings.

**Current assessment:** EXPERIMENTAL SCAFFOLD. Provider adapters, transcript encoding and a fail-closed state guard exist, with automated tests. No complete authenticated handshake, production-grade identity authority, replay-cache service, key schedule implementation, network transport or production deployment exists. The current transcript encoder is a deterministic JSON subset, not RFC 8785 JCS.
