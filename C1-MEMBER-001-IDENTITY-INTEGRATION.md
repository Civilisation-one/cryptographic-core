# C1-MEMBER-001 — Identity Integration Contract

**Version:** 0.1.0  
**Status:** DRAFT / experimental integration contract  
**Production approval:** NOT APPROVED  
**Parent specification:** C1-MEMBER-001 v0.1.0

## 1. Purpose

Define the cryptographic identity boundary used by the Civilisation.One Member Account. This contract connects member identity to the existing C1-CRYPTO identity lifecycle and trust-chain work without claiming that an operational identity authority exists.

The member account uses a hybrid identity model:
- real-world identity is verified by an approved verification process;
- the platform assigns an opaque, stable member subject identifier;
- public profile identity may be pseudonymous;
- verification status visibility is independently controlled by the member;
- disclosure of real-world identity requires a separate lawful basis and/or explicit authorization appropriate to the operation.

## 2. Non-negotiable state separation

The following are separate fields and must never be collapsed into one boolean:

| Field | Meaning | Authority |
|---|---|---|
| `identity_verified` | Whether the required identity check has succeeded | Approved verification authority |
| `verification_status` | Lifecycle state of the verification result | Verification authority |
| `verification_visibility` | Who may see a verification indicator | Member preference, constrained by policy |
| `identity_disclosure_consent` | Purpose-bound permission to disclose specified identity attributes | Member, subject to legal obligations |
| `public_profile_id` | Pseudonymous public-facing identifier | Member profile service |

A change to `verification_visibility` MUST NOT alter `identity_verified` or the underlying verification evidence.

A public badge MUST NOT expose verification evidence, legal name, date of birth, document numbers, address, biometric data, or provider reference.

## 3. Identity object boundary

The cryptographic identity object binds an opaque subject to a key and constrained purpose/scope. It does not contain raw identity documents or unnecessary personal data.

Required conceptual claims:
- schema and version;
- opaque `member_subject`;
- credential/key identifier;
- issuer identifier;
- intended audience;
- purpose and scope;
- issued-at and expiry;
- verification assurance reference;
- policy version;
- algorithm profile identifier.

The signed payload and detached signature envelope must be separately specified. Do not invent a production wire format from the current experimental canonical JSON serializer.

## 4. Verification lifecycle

Supported account-facing states:
- `UNVERIFIED`
- `PENDING`
- `VERIFIED`
- `REJECTED`
- `SUSPENDED`
- `EXPIRED`
- `REVOKED)

The existing C1-CRYPTO-004 key lifecycle and C1-CRYPTO-005 trust/revocation lifecycle are related but not identical to the member verification lifecycle. A verified person can rotate a key without losing verification; a compromised key does not automatically mean that the person's real-world identity verification is false.

Fail closed on unknown issuers, invalid signatures, expired credentials, stale/unavailable revocation evidence, audience mismatch, scope mismatch, or unsupported algorithms.

## 5. Visibility and disclosure contract

Visibility values:
- `PRIVATE`: member and explicitly authorized services only;
- `VERIFIED_MEMBERS`: verified members under an approved access policy;
- `PUBLIC`: public verification indicator only.

Visibility applies to the status indicator, not the verification evidence.

Real-name disclosure is a separate, purpose-bound operation. A member preference cannot override a mandatory legal disclosure obligation; any such exception must be separately authorized, minimized, recorded, and reviewable.

A consumer that only needs eligibility SHOULD receive a minimal proof/result (for example, “eligible: true”) rather than identity attributes.

## 6. Integration with existing C1-CRYPTO milestones

- C1-CRYPTO-004 supplies experimental identity/key lifecycle contracts.
- C1-CRYPTO-005 supplies an experimental trust-chain and revocation control-flow scaffold.
- C1-CRYPTO-006/007/008 must be reviewed for custody, authorization/audit and protocol compatibility before reuse.
- This document does not make those components production-ready.

Current known limitations from the existing specifications remain binding:
- custom canonical JSON is not RFC 8785 JCS;
- the C1-CRYPTO-005 test verifier is not cryptographic assurance;
- no production trust anchor, issuer service, HSM/KMS, durable revocation service or immutable audit store is established by this contract.

## 7. Authorization contract

Every identity disclosure request MUST bind:
`actor + subject + action + attributes + purpose + audience + consent + policy`.

Default deny. Do not infer consent from account creation, verification, wallet provisioning, MirrorME usage, or DePIN enrollment.

The member account service is authoritative for visibility preferences and consent records. C1-CRYPTO validates cryptographic authenticity and trust; it does not decide the member's product-level disclosure preference.

## 8. Required conformance tests

1. Verified identity with PRIVATE visibility is not exposed in public profile output.
2. Changing visibility does not mutate verification status or evidence.
3. Public badge output contains no legal identity attributes.
4. Real-name disclosure without matching purpose-bound authorization is denied.
5. Consent for one audience/purpose cannot be replayed for another.
6. Expired, revoked, suspended or stale credentials fail closed.
7. Unknown issuer and unsupported algorithm fail closed.
8. Key rotation preserves the member subject while changing key identifier.
9. Compromised key is not reinstated; replacement requires new key material.
10. Verification suspension and cryptographic key revocation remain distinct states.
11. Replayed disclosure requests are rejected or idempotently handled.
12. Audit records contain references and decisions, never raw identity evidence or secrets.

## 9. Production gates

Before production use:
- select and assess an identity verification provider;
- define jurisdiction, lawful basis, retention and data-subject rights;
- freeze standardized serialization and signature profile;
- integrate a reviewed cryptographic provider and official vectors;
- implement durable trust-anchor and revocation management;
- implement dual-control issuer and recovery workflows;
- complete privacy and threat-model review;
- complete independent security audit and resolve critical/high findings.

**Assessment: SPECIFIED INTEGRATION CONTRACT. NOT A LIVE IDENTITY SERVICE.**
