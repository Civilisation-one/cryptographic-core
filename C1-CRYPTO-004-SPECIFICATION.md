# C1-CRYPTO-004 — Identity Authority and Key Lifecycle

**Status:** DRAFT / experimental reference contracts  
**Version:** 0.1.0  
**Production approval:** NOT APPROVED

## Objective
Define the security boundary for issuing, validating, rotating, suspending and revoking Civilisation.One cryptographic identities. This milestone provides contracts and deterministic validation rules; it does not create a live certificate authority, KMS, HSM or production trust root.

## Authority and separation of duties
- Root trust anchors are created and held outside application runtime, preferably in independently administered HSM custody.
- Issuers receive minimum role, scope and validity delegation.
- An issuer MUST NOT approve its own root trust, policy changes or exceptional recovery.
- Issuance and rotation require authenticated request, policy validation, independent approval and auditable evidence.
- Revocation authority is distinct from ordinary member support.
- Human governance approves trust anchors, issuer delegation, policy changes and recovery.
- Private signing keys MUST NOT be stored in source control, this repository, browser storage, ordinary application databases or logs.

## Identity object
The signed payload binds schema/version, opaque subject ID, key ID, role, purpose/scope, issuer, validity interval, policy version, algorithm identifier and public key descriptor. The signature is excluded from the signed payload. Key IDs are derived from the canonical public-key descriptor and algorithm, never user-chosen labels.

The experimental implementation uses the repository's deterministic JSON subset. This is NOT RFC 8785 JCS. A production profile must freeze standardized canonical encoding, exact byte serialization, size limits and signature context.

## Validation requirements
An identity is accepted only if schema and encoding are bounded and valid; required fields are present; role and purpose match; trusted time is within validity; issuer chains to an explicit trust anchor and is authorized for the requested role/scope; identity signature verifies; key ID matches the public-key descriptor; key is not revoked, suspended or compromised; revocation information is fresh; and policy version is accepted. Fail closed. Unknown issuers and weaker algorithm fallback are rejected. Unavailable or stale revocation data is not equivalent to good status.

## Lifecycle
PENDING -> ACTIVE -> RETIRING -> REVOKED.
Exceptional transitions: PENDING -> REVOKED; ACTIVE -> SUSPENDED; SUSPENDED -> ACTIVE only after separately authorized reinstatement; ACTIVE, SUSPENDED or RETIRING -> COMPROMISED. REVOKED and COMPROMISED are terminal. Compromised keys are never reinstated; replacement requires a new key pair and identity issuance.

Rotation links old/new key IDs, independent approval evidence, effective time and overlap policy. A replacement key should be active before the old key is retired, except emergency compromise handling.

## Custody and recovery
- Generate private keys inside approved cryptographic hardware/provider boundaries where feasible.
- Disable private-key export by default; exceptions require documented policy and dual control.
- Encrypt and separate backups; test recovery without exposing key material.
- Recovery requires multiple independent approvers, out-of-band subject verification, risk checks and an independently witnessed audit record.
- Lost private keys are not reconstructed from public data. Recovery issues a new key.
- Record key destruction/zeroization and document runtime/hardware limitations.

## Revocation distribution
A revocation record includes key ID, issuer, reason code, effective time, monotonic sequence, freshness metadata and authority signature. Consumers validate authority, signature, sequence and freshness. Rollback is rejected. Public reason disclosure is minimized; sensitive incident evidence remains access-controlled.

## Audit
Record issuer creation/delegation, identity request/approval/issuance, suspension/reinstatement, rotation, revocation, compromise, recovery and key destruction. Events include actor, policy version, subject/key IDs, timestamps, decision, reason code, evidence references and previous-event linkage. Never log private keys, shared secrets or recovery credentials. This repository does not implement append-only audit storage.

## Acceptance gates
This milestone provides typed authority/revocation contracts, canonical payload construction and key-ID derivation for the current experimental encoding, pure metadata validation, guarded lifecycle transitions and tests. It does NOT provide live trust anchors, signature issuance or certificate-chain verification, revocation service/freshness, HSM/KMS, dual-control workflow, immutable audit storage, recovery or wallet integration.

Before production: freeze standardized serialization and signature profile; integrate a reviewed constant-time provider; pass official vectors and interoperability tests; implement trust-chain and revocation verification; threat-model issuer compromise and recovery; verify HSM/KMS controls; conduct independent security audit; resolve critical/high findings; publish incident runbooks.

**Current assessment: EXPERIMENTAL CONTRACTS AND LOCAL VALIDATION ONLY. No live authority or production identity service exists.**