import test from "node:test";
import assert from "node:assert/strict";
import { AuthorizationEngine } from "../src/crypto007/authorization.js";
import { AuditLedger, InMemoryAuditStore } from "../src/crypto007/audit.js";
import type {
  ApprovalSignatureVerifier, AuthorizationPolicy, AuthorizationRequest, SignedApproval,
} from "../src/crypto007/contracts.js";

class StubVerifier implements ApprovalSignatureVerifier {
  valid = true;
  async verify(): Promise<boolean> { return this.valid; }
}
const request: AuthorizationRequest = {
  schema: "C1-AUTH-REQUEST/v1", authorizationId: "auth-001",
  operation: "KEY_ROTATE", targetIds: ["key-old"], requestDigest: "request-digest",
  requesterId: "requester", policyVersion: "policy-1",
  issuedAt: 100, expiresAt: 200, nonce: "nonce-1",
};
const policy: AuthorizationPolicy = {
  policyVersion: "policy-1", operation: "KEY_ROTATE",
  allowedApproverRoles: ["SECURITY_OFFICER"], requiredApprovals: 2,
  maximumLifetimeSeconds: 120,
};
const approval = (id: string, changes: Partial<SignedApproval> = {}): SignedApproval => ({
  schema: "C1-SIGNED-APPROVAL/v1", authorizationId: "auth-001",
  requestDigest: "request-digest", policyVersion: "policy-1",
  approverId: id, approverKeyId: `key-${id}`, role: "SECURITY_OFFICER",
  decision: "APPROVE", issuedAt: 110, expiresAt: 190,
  signature: new Uint8Array([1, 2, 3]), ...changes,
});

test("authorization accepts distinct valid signed approvers and rejects nonce replay", async () => {
  const engine = new AuthorizationEngine(new StubVerifier(), () => 150);
  const approvals = [approval("alice"), approval("bob")];
  const result = await engine.evaluate(request, approvals, policy);
  assert.equal(result.authorized, true);
  assert.deepEqual(result.approvedBy, ["alice", "bob"]);
  const replay = await engine.evaluate(request, approvals, policy);
  assert.equal(replay.code, "REPLAY");
});

test("authorization fails closed on bad signature, self approval, duplicate approver and insufficient quorum", async () => {
  const verifier = new StubVerifier();
  const engine = new AuthorizationEngine(verifier, () => 150);
  verifier.valid = false;
  assert.equal((await engine.evaluate({ ...request, nonce: "n2" }, [approval("a"), approval("b")], policy)).code, "INVALID_SIGNATURE");
  verifier.valid = true;
  assert.equal((await engine.evaluate({ ...request, nonce: "n3" }, [approval("requester"), approval("b")], policy)).code, "SELF_APPROVAL");
  assert.equal((await engine.evaluate({ ...request, nonce: "n4" }, [approval("a"), approval("a")], policy)).code, "DUPLICATE_APPROVER");
  assert.equal((await engine.evaluate({ ...request, nonce: "n5" }, [approval("a")], policy)).code, "INSUFFICIENT_QUORUM");
});

test("denial vetoes; role, expiry, future issue and request substitution are rejected", async () => {
  const engine = new AuthorizationEngine(new StubVerifier(), () => 150);
  assert.equal((await engine.evaluate({ ...request, nonce: "n6" }, [approval("a", { decision: "DENY" }), approval("b")], policy)).code, "DENIED");
  assert.equal((await engine.evaluate({ ...request, nonce: "n7" }, [approval("a", { role: "MEMBER" }), approval("b")], policy)).code, "POLICY_MISMATCH");
  assert.equal((await engine.evaluate({ ...request, nonce: "n8" }, [approval("a", { expiresAt: 150 }), approval("b")], policy)).code, "POLICY_MISMATCH");
  assert.equal((await engine.evaluate({ ...request, nonce: "n9" }, [approval("a", { issuedAt: 151 }), approval("b")], policy)).code, "POLICY_MISMATCH");
  assert.equal((await engine.evaluate({ ...request, nonce: "n10", requestDigest: "changed" }, [approval("a"), approval("b")], policy)).code, "POLICY_MISMATCH");
});

test("audit ledger verifies append-only sequence and detects tampering", async () => {
  const store = new InMemoryAuditStore();
  const ledger = new AuditLedger(store, () => 123);
  await ledger.append({
    actorId: "executor", action: "KEY_ROTATE", targetId: "key-old",
    authorizationId: "auth-001", outcome: "SUCCESS", metadataDigest: "meta-hash",
  });
  await ledger.append({
    actorId: "executor", action: "KEY_RETIRE", targetId: "key-old",
    authorizationId: "auth-001", outcome: "SUCCESS", metadataDigest: "meta-hash-2",
  });
  assert.deepEqual(await ledger.verify(), { valid: true, checked: 2 });
  const tampered = await store.readAll();
  const mutable = tampered as Array<(typeof tampered)[number]>;
  const first = mutable[0];
  assert.ok(first);
  mutable[0] = { ...first, action: "ALTERED" };
  const brokenStore = {
    async append(): Promise<void> { throw new Error("not used"); },
    async readAll() { return mutable; },
  };
  const broken = await new AuditLedger(brokenStore, () => 123).verify();
  assert.equal(broken.valid, false);
  assert.equal(broken.reason, "HASH");
});

test("audit store rejects sequence conflicts and missing links", async () => {
  const store = new InMemoryAuditStore();
  const ledger = new AuditLedger(store, () => 123);
  await ledger.append({
    actorId: "operator", action: "SUSPEND", targetId: "key-1",
    authorizationId: "auth-2", outcome: "SUCCESS", metadataDigest: "d",
  });
  await assert.rejects(() => store.append(1, {
    sequence: 2, timestamp: 123, actorId: "operator", action: "x", targetId: "key",
    authorizationId: "auth", outcome: "SUCCESS", metadataDigest: "d",
    previousHash: "0".repeat(64), eventHash: "0".repeat(64),
  }), /AUDIT_SEQUENCE_CONFLICT/);
});
