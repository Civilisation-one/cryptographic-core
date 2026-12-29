# C1-CRYPTO-005 — Trust Chain and Revocation Engine

**Status:** EXPERIMENTAL IMPLEMENTATION / NOT PRODUCTION APPROVED  
**Version:** 0.1.0

## Objective
Validate signed identities against explicit root anchors, constrained delegated issuers and fresh signed revocation evidence. Decisions are structured and fail closed.

## Trust model
- Trust anchors are provisioned out-of-band; issuer IDs alone never establish trust.
- Issuer credentials bind signer ID, delegated issuer ID, ML-DSA-65 public key, role/purpose scope, validity and delegation depth.
- The chain is ordered direct issuer first, root-most delegated issuer last. Each credential is signed by the next credential's key; the final credential is signed by a configured root.
- Cycles, broken links, unknown roots, invalid encodings, expired credentials and invalid signatures fail closed.
- The identity signature is verified by its direct issuer key.
- Root-signed revocation snapshots are freshness-bounded and monotonically sequenced. Stale, future-dated, unavailable, malformed, unsigned or rolled-back snapshots fail closed.
- Revoked and suspended key IDs are rejected.

## Implementation
TrustChainEngine accepts configured anchors, an injected TrustSignatureVerifier and a RevocationSnapshotProvider. Signature verification receives explicit algorithm, public key, message and signature bytes. Payload encoders are domain-separated and exclude signatures.

The repository canonical JSON serializer is a custom subset, NOT RFC 8785 JCS. This experimental wire representation is not approved for cross-implementation production use. Revocation is a single-root signed snapshot, not a distributed CRL/OCSP service.

## Tests and limitations
Tests cover successful control flow, unknown root, delegation escalation, revoked identity, stale/future snapshot, unavailable source and sequence rollback. The test verifier returns true unconditionally and provides NO cryptographic assurance.

The sequence cache is in-memory only: it does not survive restart or coordinate instances. Equal sequence numbers are accepted; production must bind sequence to immutable snapshot digest and define same-sequence conflict handling. Caller-supplied time requires a trusted clock. Current implementation is a control-flow scaffold, not a validated trust service.

Production requires standardized serialization, frozen signature profile, reviewed ML-DSA provider and official vectors, durable anti-rollback state, secure anchor provisioning, revocation distribution design, independent review and security audit.

**Assessment: EXPERIMENTAL CONTROL-FLOW ENGINE. No production trust infrastructure exists.**
