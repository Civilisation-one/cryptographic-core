# C1-CRYPTO-007 — Human Authorization and Independent Audit

**Status:** EXPERIMENTAL REFERENCE IMPLEMENTATION  
**Version:** 0.1.0  
**Production approval:** NOT APPROVED

## Objective

Provide an explicit authorization decision boundary for consequential cryptographic operations and a tamper-evident audit-chain format. The system enforces separation of requester, approvers and executor; operation/target/expiry/policy binding; cryptographic approval verification through an injected verifier; quorum and role constraints; and append-only event sequencing.

## Signed approval model

Each approval signs a canonical, domain-separated payload binding:
- schema and policy version;
- authorization ID and operation;
- exact target identifiers and request digest;
- requester identity;
- approver identity, role and decision;
- issue and expiry times;
- nonce.

The authorization bundle is evaluated against an explicit policy. Requester cannot approve their own request; approver identities must be distinct; each approver must hold an allowed role; approval signatures must verify under the configured identity key; all approvals must bind the same request; deny decisions veto; expired, future-dated, duplicate, malformed or insufficient-quorum evidence fails closed.

A verifier interface is injected. The reference package does not itself establish identity trust; callers must connect it to the C1-CRYPTO-005 trust engine and an audited signature provider. A test verifier is not production evidence.

## Execution boundary

The authorization engine returns a decision and evidence digest. It does not execute the requested operation. The executor must independently re-check authorization immediately before acting, enforce idempotency, and record the outcome. Authorization is not a bearer permission detached from its target, policy, expiry or nonce.

## Audit chain

Events are canonicalized and hashed with SHA3-256 and a domain separator. Each event binds sequence, previous event hash, timestamp, actor, action, target, authorization reference, outcome and metadata digest. Verification detects altered content, broken links, duplicate/reordered sequence numbers and invalid genesis linkage.

The included in-memory ledger is a reference implementation only. Hash chaining is tamper-evident, not immutable: an attacker able to rewrite the entire ledger can recompute hashes. Production requires independently witnessed checkpoints, durable append-only/WORM storage, signed checkpoints, external timestamping, access separation, retention and monitoring.

## Emergency controls

Emergency suspension/revocation must be narrowly scoped, time-bounded, attributable and audited. Emergency access does not bypass evidence capture or post-incident review. Recovery and reactivation require fresh authorization.

## Tests

Tests cover valid quorum, invalid signatures, self-approval, duplicate approvers, role/scope mismatch, expired/future approvals, denial veto, request substitution, nonce replay, event mutation, chain reordering and missing links.

**Current assessment:** experimental authorization decision engine and in-memory tamper-evident audit ledger. No production identity authority, immutable audit store, timestamping authority, human approval UI or executor integration is deployed.
