# Civilisation.One Cryptographic Core

C1-CRYPTO-001 · v1.0 draft foundation.

This repository contains an initial executable foundation: canonical JSON encoding, SHA3-256 domain-separated hashing, AES-256-GCM authenticated encryption, threshold-policy evaluation, and automated tests.

## Status
- Specification: proposed v1.0
- Initial software foundation: committed
- PQC provider integration: not yet implemented
- Zero-knowledge proof integration: not yet implemented
- Production approval: not granted
- Independent security audit: not completed

Do not use this repository for production identity, wallet custody, authentication, secure messaging, or sensitive personal data until the remaining controls and independent review are complete.

## Requirements
- Node.js 22+
- npm

## Commands
- npm install
- npm run typecheck
- npm test

See SPECIFICATION.md and SECURITY.md.
