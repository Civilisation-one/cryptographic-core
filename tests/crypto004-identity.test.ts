import test from "node:test";
import assert from "node:assert/strict";
import { deriveIdentityKeyId, validateIdentityMetadata, type IdentityValidationResult } from "../src/crypto004/identity.js";
import { IdentityLifecycle } from "../src/crypto004/lifecycle.js";
import type { SignedIdentityV1 } from "../src/crypto004/contracts.js";

const publicKey = new Uint8Array(1952).fill(7);
const identity: SignedIdentityV1 = {
  payload: {
    schema: "C1-IDENTITY", version: 1, subject: "subject-opaque-001",
    keyId: deriveIdentityKeyId("ML-DSA-65", publicKey), role: "client",
    purpose: "civ1-node", issuer: "issuer-test", notBefore: 1_800_000_000,
    notAfter: 1_900_000_000, policyVersion: "policy-1", algorithm: "ML-DSA-65",
    publicKey: Buffer.from(publicKey).toString("base64"),
  },
  signature: "test-signature-not-cryptographically-verified",
};
const context = {
  nowUnixSeconds: 1_850_000_000, requiredRole: "client" as const,
  requiredPurpose: "civ1-node", requiredPolicyVersion: "policy-1",
};

test("accepts structurally valid identity metadata with matching key ID", () => {
  assert.deepEqual(validateIdentityMetadata(identity, context), { valid: true });
});
test("rejects expired identity", () => {
  const result = validateIdentityMetadata(identity, { ...context, nowUnixSeconds: 1_950_000_000 });
  assert.equal(result.valid, false);
  assert.equal((result as Exclude<IdentityValidationResult, { valid: true }>).code, "INVALID_VALIDITY");
});
test("rejects role, purpose and policy mismatch", () => {
  assert.equal(validateIdentityMetadata(identity, { ...context, requiredRole: "server" }).valid, false);
  assert.equal(validateIdentityMetadata(identity, { ...context, requiredPurpose: "wallet" }).valid, false);
  assert.equal(validateIdentityMetadata(identity, { ...context, requiredPolicyVersion: "policy-2" }).valid, false);
});
test("rejects public-key substitution through key ID mismatch", () => {
  const changed = { ...identity, payload: {
    ...identity.payload, publicKey: Buffer.from(new Uint8Array(1952).fill(8)).toString("base64"),
  }};
  const result = validateIdentityMetadata(changed, context);
  assert.equal(result.valid, false);
  assert.equal((result as Exclude<IdentityValidationResult, { valid: true }>).code, "KEY_ID_MISMATCH");
});
test("rejects malformed public key length", () => {
  const changed = { ...identity, payload: { ...identity.payload, publicKey: Buffer.from([1, 2, 3]).toString("base64") }};
  assert.equal(validateIdentityMetadata(changed, context).valid, false);
});
test("identity lifecycle follows monotonic transitions", () => {
  const lifecycle = new IdentityLifecycle();
  lifecycle.transition("ACTIVE");
  lifecycle.assertUsable();
  lifecycle.transition("RETIRING");
  assert.throws(() => lifecycle.assertUsable(), /not active/);
  lifecycle.transition("REVOKED");
  assert.throws(() => lifecycle.transition("ACTIVE"), /Invalid identity lifecycle/);
});
test("compromised identity is terminal", () => {
  const lifecycle = new IdentityLifecycle();
  lifecycle.transition("ACTIVE");
  lifecycle.transition("COMPROMISED");
  assert.throws(() => lifecycle.transition("ACTIVE"), /Invalid identity lifecycle/);
});
