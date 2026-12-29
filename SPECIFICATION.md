# C1-CRYPTO-001 — Unified Cryptographic Trust Architecture

Version: 1.0-draft  
Owner: Civilisation.One  
Status: Proposed; implementation is partial  
Security boundary: identity, privacy, communications, knowledge integrity, AI authorization, governance, and digital assets.

## 1. Purpose and limits

Define controls that allow independent parties to verify authenticity, integrity, authorization, and provenance without trusting one Civilisation.One service or administrator.

Cryptography does not establish that a real-world identity claim is true, that an event occurred, or that a scientific conclusion is correct. It proves only specified cryptographic statements under stated assumptions.

The words MUST, MUST NOT, SHOULD, SHOULD NOT, and MAY are normative requirements. Security checks MUST fail closed.

## 2. Algorithm profile

Target profile:
- ML-KEM-768 — NIST FIPS 203.
- ML-DSA-65 — NIST FIPS 204.
- SLH-DSA — NIST FIPS 205.
- SHA3-256 — FIPS 202.
- AES-256-GCM — NIST SP 800-38D.
- A standardized, reviewed KDF with explicit protocol context.

Algorithm selection MUST be versioned. Implementations MUST track standards, errata, advisories, and provider versions. This target list does not imply integration or certification in this repository.

## 3. Mathematical definitions

Let Enc(x) be the one canonical byte encoding of a protocol object. Ambiguous or non-canonical encodings MUST be rejected.

### 3.1 Domain-separated digest

For domain string d and byte string x:

H_d(x) = SHA3-256(UTF8(d) || 0x00 || x)

Domains MUST be fixed and versioned. Output length is 256 bits.

### 3.2 Digital signatures

For key pair (sk, pk), message m, and signature sig:

sig = Sign(sk, m)  
Verify(pk, m, sig) ∈ {0,1}

Signatures MUST bind the exact canonical operation, protocol version, audience, policy version, expiry, and nonce where applicable.

### 3.3 Authenticated encryption

For a 32-byte key K, unique 12-byte nonce N, plaintext P, and associated data A:

(C,T) = AES-256-GCM.Enc(K,N,P,A)

Decryption MUST return plaintext only if tag verification succeeds. A 16-byte tag is required. Nonce reuse with a key is prohibited. The initial software API generates nonces internally using the operating-system CSPRNG. Distributed deployments still need durable nonce/key lifecycle controls.

### 3.4 ML-KEM key establishment

For recipient public key pk_B:

(ct, ss_A) = MLKEM.Encaps(pk_B)  
ss_B = MLKEM.Decaps(sk_B, ct)

The protocol derives directional traffic keys using a standardized KDF and transcript-bound context. ML-KEM alone does not authenticate endpoints. A complete handshake MUST authenticate identities, bind the transcript, prevent replay, and reject downgrade.

### 3.5 Merkle commitment

Leaves and internal nodes use distinct domain prefixes:

L_i = H_d(0x00 || Enc(x_i))  
N_i,j = H_d(0x01 || L_i || L_j)

An inclusion proof establishes membership under a root, not truth, completeness, or trustworthy publication time. Checkpoints MUST be signed and independently witnessed.

### 3.6 Threshold authorization

For policy requiring t distinct authorized signers from set S:

Authorized(a) = count(distinct valid signers for digest(a)) >= t

All signatures MUST cover the same canonical action digest and policy version. Duplicate signer identities count once.

### 3.7 Identity validity

Identity acceptance requires valid credential, proof of key possession, trusted issuer, active key status, audience, time bounds, and policy compliance. Key possession alone does not prove a civil identity.

## 4. Security boundaries

- VIREÁX MAY propose and perform explicitly delegated low-risk actions; it MUST NOT grant itself authority.
- MirrorME MUST require configured human approval before committing protected memory changes.
- OUUM MUST preserve source, version, and provenance; signatures do not certify truth.
- CivScore MUST distinguish evidence integrity from scientific validity.
- Wallet authorization MUST be transaction-specific and independent of AI proposal.
- Governance changes MUST be approved under the currently active policy.
- Executors MUST independently verify authorization and replay state.

## 5. Capability contract

A capability MUST bind subject, issuer, action, resource, scope, audience, issued-at, expiry, unique nonce, policy version, and approval requirements. It MUST be signed by an authorized issuer. The executor MUST check signature, scope, audience, expiry, revocation, and atomically consume the one-time nonce.

## 6. Key lifecycle

States: GENERATED -> REGISTERED -> ACTIVE -> ROTATION_PENDING -> REVOKED or EXPIRED -> DESTROYED.

Private keys MUST be generated using an approved CSPRNG and protected by KMS/HSM or equivalent secure keystore. They MUST NOT be committed to source control or logged. Rotation MUST preserve historical public-key and trust-state evidence. Recovery MUST use an independently reviewed threshold process and MUST NOT bypass identity verification.

## 7. Audit and evidence

Audit records MUST include canonical record hash, sequence, previous hash, actor, action, timestamp source, policy version, and signatures. A hash chain alone is not immutable: checkpoints MUST be replicated to independent witnesses with externally verifiable timestamps. Rollback, truncation, fork, and equivocation MUST be detectable.

Scientific records SHOULD commit to dataset digest, preregistration digest, code and dependency versions, execution environment, model parameters, outputs, and evaluator identity. Cryptographic integrity MUST remain separate from empirical validity.

## 8. Privacy and zero knowledge

A zero-knowledge proof MAY prove a narrowly defined credential predicate without revealing the credential. The proof system, setup assumptions, circuit, trusted setup (if any), revocation method, and verifier MUST be specified and audited before deployment. No ZK implementation is currently shipped here.

## 9. Failure behaviour

All security checks MUST fail closed. Malformed input, missing provider, unknown algorithm, stale trust data, invalid tag, expired capability, revoked key, duplicate nonce, or unavailable authorization service MUST NOT produce success. State labels distinguish LIVE, STALE, UNAVAILABLE, SIMULATED, ESTIMATED, PARTIAL, and INVALID.

## 10. Repository implementation status

Implemented in this initial foundation:
- deterministic canonical JSON encoding for supported JSON values;
- SHA3-256 and domain-separated hashing;
- AES-256-GCM encryption/decryption with authentication;
- generic threshold-policy evaluation;
- automated tests for these functions.

Not implemented:
- ML-KEM, ML-DSA, or SLH-DSA provider integration;
- authenticated PQC handshake;
- durable KMS/HSM integration;
- identity issuance and revocation service;
- ZK proof system;
- distributed nonce registry;
- independent audit witnesses;
- production wallet integration;
- external security audit.

Production release is prohibited until remaining controls, interoperability and adversarial tests, operational key protection, and independent security review are complete.
