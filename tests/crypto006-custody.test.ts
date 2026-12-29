import test from "node:test";
import assert from "node:assert/strict";
import { CustodyError, KeyCustodyManager } from "../src/crypto006/manager.js";
import type {
  KeyApprovalEvidence, KeyCustodyProvider, KeyGenerationRequest, ProviderKeyDescriptor,
} from "../src/crypto006/contracts.js";

class TestProvider implements KeyCustodyProvider {
  readonly generated: KeyGenerationRequest[] = [];
  readonly destroyed: string[] = [];
  failGenerate = false;
  confirmDestroy = true;
  async generateKey(request: KeyGenerationRequest): Promise<ProviderKeyDescriptor> {
    this.generated.push(request);
    if (this.failGenerate) throw new Error("simulated provider outage");
    return {
      keyId: `key-${this.generated.length}`, providerKeyRef: `opaque-ref-${this.generated.length}`,
      algorithm: request.algorithm, purpose: request.purpose, extractable: false,
    };
  }
  async destroyKey(ref: string): Promise<{ confirmed: boolean }> {
    this.destroyed.push(ref);
    return { confirmed: this.confirmDestroy };
  }
}

const approval = (operation: "ROTATE" | "DESTROY", targetKeyIds: string[]): KeyApprovalEvidence => ({
  operation, targetKeyIds, requesterId: "requester",
  approverIds: ["approver-a", "approver-b"], requiredApprovals: 2,
  issuedAt: 100, expiresAt: 300, evidenceId: `evidence-${operation}`,
});
const request: KeyGenerationRequest = {
  algorithm: "ML-DSA-65", purpose: "IDENTITY_SIGNING",
  extractable: false, idempotencyKey: "create-1",
};

test("requests non-exportable keys and never falls back when provider fails", async () => {
  const provider = new TestProvider();
  const manager = new KeyCustodyManager(provider, () => 150);
  const created = await manager.create(request);
  assert.equal(created.state, "PENDING");
  assert.equal(provider.generated[0]?.extractable, false);
  provider.failGenerate = true;
  await assert.rejects(() => manager.create({ ...request, idempotencyKey: "create-2" }),
    (error: unknown) => error instanceof CustodyError && error.code === "PROVIDER_FAILURE");
  assert.equal(manager.list().length, 1);
});

test("only ACTIVE keys with matching purpose can be used", async () => {
  const manager = new KeyCustodyManager(new TestProvider(), () => 150);
  const key = await manager.create(request);
  await assert.rejects(() => manager.authorizeUse(key.descriptor.keyId, "IDENTITY_SIGNING"),
    (error: unknown) => error instanceof CustodyError && error.code === "KEY_NOT_ACTIVE");
  manager.transition(key.descriptor.keyId, "ACTIVE");
  await manager.authorizeUse(key.descriptor.keyId, "IDENTITY_SIGNING");
  await assert.rejects(() => manager.authorizeUse(key.descriptor.keyId, "DATA_ENCRYPTION"),
    (error: unknown) => error instanceof CustodyError && error.code === "PURPOSE_MISMATCH");
});

test("rejects duplicate or self-approving/insufficient/expired approval evidence", async () => {
  const manager = new KeyCustodyManager(new TestProvider(), () => 150);
  const key = await manager.create(request);
  const invalid = [
    { ...approval("DESTROY", [key.descriptor.keyId]), approverIds: ["requester", "approver-b"] },
    { ...approval("DESTROY", [key.descriptor.keyId]), approverIds: ["approver-a", "approver-a"] },
    { ...approval("DESTROY", [key.descriptor.keyId]), approverIds: ["approver-a"], requiredApprovals: 2 },
    { ...approval("DESTROY", [key.descriptor.keyId]), expiresAt: 150 },
    { ...approval("DESTROY", ["different-key"]) },
  ];
  for (const evidence of invalid) {
    await assert.rejects(() => manager.destroy(key.descriptor.keyId, evidence),
      (error: unknown) => error instanceof CustodyError && error.code === "INVALID_APPROVAL");
  }
});

test("rotation provisions and activates replacement before retiring old key", async () => {
  const provider = new TestProvider();
  const manager = new KeyCustodyManager(provider, () => 150);
  const old = await manager.create(request);
  manager.transition(old.descriptor.keyId, "ACTIVE");
  const result = await manager.rotate(old.descriptor.keyId, approval("ROTATE", [old.descriptor.keyId]), 250, "rotate-1");
  assert.equal(result.replacement.state, "ACTIVE");
  assert.equal(manager.get(old.descriptor.keyId).state, "RETIRING");
  assert.equal(manager.get(old.descriptor.keyId).replacedBy, result.replacement.descriptor.keyId);
  assert.equal(result.replacement.replaces, old.descriptor.keyId);
});

test("destruction requires provider confirmation and terminal state", async () => {
  const provider = new TestProvider();
  const manager = new KeyCustodyManager(provider, () => 150);
  const key = await manager.create(request);
  provider.confirmDestroy = false;
  await assert.rejects(() => manager.destroy(key.descriptor.keyId, approval("DESTROY", [key.descriptor.keyId])),
    (error: unknown) => error instanceof CustodyError && error.code === "DESTRUCTION_UNCONFIRMED");
  assert.equal(manager.get(key.descriptor.keyId).state, "PENDING");
  provider.confirmDestroy = true;
  manager.transition(key.descriptor.keyId, "ACTIVE");
  manager.transition(key.descriptor.keyId, "RETIRING");
  const destroyed = await manager.destroy(key.descriptor.keyId, approval("DESTROY", [key.descriptor.keyId]));
  assert.equal(destroyed.state, "DESTROYED");
  assert.throws(() => manager.transition(key.descriptor.keyId, "ACTIVE"), /Invalid key state transition/);
});
