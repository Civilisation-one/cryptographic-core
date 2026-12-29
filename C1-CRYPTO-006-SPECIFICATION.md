# C1-CRYPTO-006 — Key Management and Custody

**Status:** EXPERIMENTAL REFERENCE IMPLEMENTATION  
**Version:** 0.1.0  
**Production approval:** NOT APPROVED

## 1. Objective and boundary

Define provider-neutral contracts and a fail-closed coordinator for cryptographic key creation, activation, use authorization, rotation and destruction. The coordinator never receives private-key bytes. A production deployment MUST keep private material inside an approved HSM/KMS or equivalent isolated cryptographic boundary.

This milestone does not implement an HSM, KMS, hardware attestation, backup service, disaster recovery service or production authorization system. The included provider interface is an integration boundary, not evidence that a provider is secure.

## 2. Key separation

Keys are purpose-bound. The initial supported purpose taxonomy is:
- IDENTITY_SIGNING
- HANDSHAKE_SIGNING
- KEY_ENCAPSULATION
- DATA_ENCRYPTION
- AUDIT_SIGNING

A key MUST NOT be silently reused across purposes. Algorithm and purpose are immutable after creation. Key IDs and provider references are opaque identifiers; private key material MUST never appear in application state, logs, serialized records, source control or test fixtures.

## 3. Custody contract

A provider MUST:
- Generate key material inside its protected boundary.
- Return only opaque handle, public key (where applicable), algorithm and provider metadata.
- Enforce non-exportability for private keys by default.
- Enforce algorithm and operation restrictions server-side.
- Authenticate and authorize every operation.
- Support auditable destruction and report whether destruction was confirmed.
- Fail closed on timeout, unavailable service, ambiguous result or policy mismatch.

The coordinator MUST NOT implement software fallback to exportable keys when a provider fails.

## 4. Lifecycle

States: PENDING, ACTIVE, SUSPENDED, RETIRING, DESTROYED, COMPROMISED.

Allowed transitions:
- PENDING -> ACTIVE | DESTROYED
- ACTIVE -> SUSPENDED | RETIRING | COMPROMISED
- SUSPENDED -> ACTIVE | RETIRING | COMPROMISED
- RETIRING -> DESTROYED | COMPROMISED
- COMPROMISED -> DESTROYED
- DESTROYED is terminal.

Only ACTIVE keys may be used. The coordinator checks state and purpose before invoking the provider. Provider-side authorization remains mandatory because local state can be stale or bypassed.

## 5. Human authorization

Destructive operations and key rotation require an authorization evidence object issued by a separately governed authorization service. This reference coordinator validates the minimum structure:
- operation and target key IDs are bound;
- requester and approvers are distinct;
- approver IDs are unique;
- at least two distinct approvers are present;
- authorization is within its validity interval.

This local structural check is NOT authentication of the people, verification of signed approvals, proof of role eligibility, or a substitute for dual-control enforcement in the HSM/KMS. Production must verify signed, policy-bound approvals independently and enforce quorum at the provider boundary.

## 6. Rotation

Rotation creates a new key with the same declared purpose and algorithm policy, and records the relationship between old and replacement IDs. The new key must be provisioned and activated before the old key is retired. The overlap window is explicit. Emergency compromise handling may require immediate suspension and revocation rather than normal overlap.

Rotation is not an atomic distributed transaction. Production orchestration must define idempotency, crash recovery, reconciliation and rollback behavior. It must not destroy the old key until dependent systems confirm migration or an approved emergency procedure applies.

## 7. Backup and recovery

No private-key export or backup is implemented here. Production recovery must use provider-native encrypted backup, geographically and administratively separated controls, threshold/dual control, periodic restore exercises, and independently witnessed audit. Lost non-exportable keys are replaced through re-issuance; public data cannot reconstruct private keys.

## 8. Required tests and acceptance

Tests cover state transitions, purpose mismatch, non-exportable generation requests, approval quorum/uniqueness/expiry, provider failure, no software fallback, and rotation ordering. Test doubles are explicitly non-cryptographic and do not establish HSM security.

Production gates: select and assess HSM/KMS; threat-model key compromise and insider abuse; verify provider attestation and access controls; validate key algorithms and official vectors; test backup/restore and destruction; establish incident and recovery runbooks; independent security review; signed approval verification; durable audit; deployment/rollback exercises.

**Current assessment: experimental coordinator and contracts only. No HSM/KMS, production custody, backup, recovery or live key service is deployed.**
