# C1-CRYPTO-008 — Protocol Integration and Wire Profile

**Status:** EXPERIMENTAL IMPLEMENTATION / NOT PRODUCTION APPROVED  
**Version:** 0.1.0  
**Parent:** C1-CRYPTO-002 through C1-CRYPTO-007

## 1. Objective

C1-CRYPTO-008 integrates the existing post-quantum provider interfaces and handshake transcript scaffold with a versioned wire framing profile, transcript hashing, a fixed HKDF-SHA-384 key schedule, role-separated transcript signature inputs, and Finished key-confirmation MACs.

This milestone provides reusable protocol primitives. It does **not** claim a complete network client/server implementation, interoperable deployment, or production-ready cryptographic service.

## 2. Fixed experimental suite

| Field | Version 1 selection |
|---|---|
| KEM | ML-KEM-768 (FIPS 203) |
| Authentication | ML-DSA-65 (FIPS 204) |
| Transcript hash | SHA3-256 (FIPS 202) |
| KDF | HKDF-SHA-384 (RFC 5869) |
| Traffic AEAD target | AES-256-GCM |
| Suite ID | C1-PQ-1 |

The experimental JavaScript provider remains non-constant-time and not independently audited. The profile's `productionApproved` value is false.

## 3. Wire framing

Each message is encoded as:

- 4-byte magic: ASCII `C1C8`;
- 4-byte unsigned big-endian payload length;
- canonical JSON UTF-8 payload.

Payload length is 1 through 65,536 bytes. The decoder rejects incorrect magic, truncated/trailing data, oversized payloads, invalid JSON, and payloads that do not exactly match the repository canonical JSON serializer.

The canonical serializer is a repository-specific deterministic JSON subset. It is **not RFC 8785 JCS**, deterministic CBOR, or a published Internet wire standard. Therefore this is a versioned experimental profile, not a claim of standards interoperability. Any encoding change requires a new protocol version.

## 4. Transcript authentication

The existing C1-CRYPTO-002 transcript encoder binds ClientHello and ServerHello-without-signature, including the complete suite offer list, selected suite, nonces, session ID, KEM public key/ciphertext, service and peer key identifiers.

C1-CRYPTO-008 transcript hash:

`TH = SHA3-256("C1-CRYPTO-008/TRANSCRIPT-HASH/v1" || 0x00 || transcriptBytes)`

Signature input for sender role (r) and key identifier (kid):

`"C1-CRYPTO-008/AUTH/" || r || "/v1" || 0x00 || TH || 0x00 || UTF8(kid)`

Both peers must verify the opposite role's ML-DSA-65 signature against the trusted identity key and exact transcript hash. The caller must obtain that key from the C1-CRYPTO-005 trust engine; a key identifier supplied by an untrusted message is not itself trusted.

## 5. Key schedule

Inputs: 32-byte ML-KEM shared secret, 32-byte client nonce, 32-byte server nonce, 32-byte transcript hash and the exact suite identifier.

`salt = SHA3-256("C1-CRYPTO-008/SALT/v1" || 0x00 || clientNonce || serverNonce || TH)`

`PRK = HKDF-Extract-SHA-384(salt, kemSharedSecret)`

Each output is an independent HKDF-Expand operation using a distinct label and a canonical context containing protocol ID, version, suite and transcript hash:

| Label | Output |
|---|---:|
| CLIENT-TRAFFIC-KEY | 32 bytes |
| SERVER-TRAFFIC-KEY | 32 bytes |
| CLIENT-TRAFFIC-IV | 12 bytes |
| SERVER-TRAFFIC-IV | 12 bytes |
| CLIENT-FINISHED | 32 bytes |
| SERVER-FINISHED | 32 bytes |

The traffic key and IV outputs are directional. Implementations must maintain a per-direction record sequence and derive each AES-GCM nonce by a reviewed, injective sequence-number construction from the 96-bit base IV. Reusing a nonce with a traffic key is forbidden.

## 6. Finished key confirmation

`Finished_r = HMAC-SHA-384(K_FINISHED_r, "C1-CRYPTO-008/FINISHED/" || r || "/v1" || 0x00 || TH)`

A receiver must compare the received 48-byte MAC using constant-time equality. Server and client Finished keys are distinct. Neither peer may mark the session established or release application data until both the peer signature and peer Finished MAC are verified.

## 7. Replay, identity and authorization requirements

The protocol integration must be used with:
- fresh 32-byte client and server nonces from an OS-backed CSPRNG;
- unique session identifiers;
- an atomic replay guard keyed by peer key ID, session ID and client nonce;
- C1-CRYPTO-005 trust-chain and fresh revocation verification for both peer identities;
- C1-CRYPTO-007 human authorization for consequential administrative operations, not ordinary session establishment;
- strict state progression and fail-closed timeout handling.

C1-CRYPTO-008 does not implement a distributed replay store, trusted clock, network timeout policy, or identity authority. Those must be supplied by deployment infrastructure and tested under concurrency and outage.

## 8. Implementation contents

- `src/crypto008/protocol.ts`: wire frame encode/decode, SHA3 transcript hashing, HKDF-SHA-384 key schedule, role-separated Finished MAC, role/key-bound signature input.
- `tests/crypto008-protocol.test.ts`: framing, canonicality, malformed input, key separation, Finished verification and role-binding tests.

## 9. Acceptance gaps

Before production approval:
1. replace or formally standardize the custom JSON encoding and publish cross-language test vectors;
2. implement complete client and server handshake orchestration and transport integration;
3. connect identity verification directly to configured C1-CRYPTO-005 trust anchors and revocation;
4. connect ML-KEM and ML-DSA through independently reviewed constant-time providers;
5. implement record-layer AES-256-GCM nonce/sequence handling and rekey policy;
6. add official FIPS known-answer tests and HKDF-SHA-384 vectors;
7. add replay-cache concurrency, timeout, malformed-network and fuzz tests;
8. demonstrate independent implementation interoperability;
9. complete independent cryptographic review.

**Current assessment:** experimental protocol primitives committed. No production deployment, complete authenticated client/server handshake, independent interoperability proof, or security certification.
