import type {
  KeyApprovalEvidence, KeyCustodyProvider, KeyGenerationRequest, KeyPurpose,
  KeyRotationResult, ManagedKeyRecord, ManagedKeyState, ProviderKeyDescriptor,
} from "./contracts.js";

export type CustodyErrorCode =
  | "INVALID_REQUEST" | "DUPLICATE_KEY" | "KEY_NOT_FOUND" | "KEY_NOT_ACTIVE"
  | "PURPOSE_MISMATCH" | "INVALID_APPROVAL" | "PROVIDER_FAILURE" | "DESTRUCTION_UNCONFIRMED";

export class CustodyError extends Error {
  constructor(readonly code: CustodyErrorCode, message: string) {
    super(message);
    this.name = "CustodyError";
  }
}

const transitions: Readonly<Record<ManagedKeyState, readonly ManagedKeyState[]>> = {
  PENDING: ["ACTIVE", "DESTROYED"],
  ACTIVE: ["SUSPENDED", "RETIRING", "COMPROMISED"],
  SUSPENDED: ["ACTIVE", "RETIRING", "COMPROMISED"],
  RETIRING: ["DESTROYED", "COMPROMISED"],
  COMPROMISED: ["DESTROYED"],
  DESTROYED: [],
};

function validateApproval(
  approval: KeyApprovalEvidence,
  operation: "ROTATE" | "DESTROY",
  targetKeyIds: readonly string[],
  now: number,
): void {
  const approvers = new Set(approval.approverIds);
  if (
    approval.operation !== operation ||
    approval.targetKeyIds.length !== targetKeyIds.length ||
    !targetKeyIds.every((id) => approval.targetKeyIds.includes(id)) ||
    !approval.requesterId ||
    approvers.has(approval.requesterId) ||
    approvers.size !== approval.approverIds.length ||
    approval.requiredApprovals < 2 ||
    approvers.size < approval.requiredApprovals ||
    !approval.evidenceId ||
    !Number.isSafeInteger(approval.issuedAt) ||
    !Number.isSafeInteger(approval.expiresAt) ||
    approval.issuedAt > now ||
    approval.expiresAt <= now ||
    approval.expiresAt <= approval.issuedAt
  ) {
    throw new CustodyError("INVALID_APPROVAL", "Approval evidence is invalid, expired, or lacks independent quorum");
  }
}

function validateDescriptor(d: ProviderKeyDescriptor, request: KeyGenerationRequest): void {
  if (
    !d.keyId || !d.providerKeyRef || d.algorithm !== request.algorithm ||
    d.purpose !== request.purpose || d.extractable !== false ||
    (d.publicKey !== undefined && !(d.publicKey instanceof Uint8Array))
  ) {
    throw new CustodyError("PROVIDER_FAILURE", "Provider returned an invalid or policy-mismatched key descriptor");
  }
}

export class KeyCustodyManager {
  readonly #records = new Map<string, ManagedKeyRecord>();

  constructor(
    private readonly provider: KeyCustodyProvider,
    private readonly now: () => number = () => Math.floor(Date.now() / 1000),
  ) {}

  list(): readonly ManagedKeyRecord[] {
    return [...this.#records.values()].map((record) => ({ ...record }));
  }

  get(keyId: string): ManagedKeyRecord {
    const record = this.#records.get(keyId);
    if (!record) throw new CustodyError("KEY_NOT_FOUND", "Managed key was not found");
    return { ...record };
  }

  async create(request: KeyGenerationRequest): Promise<ManagedKeyRecord> {
    if (!request.algorithm || !request.idempotencyKey || request.extractable !== false) {
      throw new CustodyError("INVALID_REQUEST", "Key generation must specify algorithm, idempotency key and extractable=false");
    }
    let descriptor: ProviderKeyDescriptor;
    try {
      descriptor = await this.provider.generateKey(request);
      validateDescriptor(descriptor, request);
    } catch (error) {
      if (error instanceof CustodyError) throw error;
      throw new CustodyError("PROVIDER_FAILURE", "Key provider failed; no software fallback is permitted");
    }
    if (this.#records.has(descriptor.keyId)) {
      throw new CustodyError("DUPLICATE_KEY", "Provider returned a key ID already managed");
    }
    const record: ManagedKeyRecord = {
      descriptor: { ...descriptor }, state: "PENDING", createdAt: this.now(),
    };
    this.#records.set(descriptor.keyId, record);
    return { ...record };
  }

  transition(keyId: string, next: ManagedKeyState): ManagedKeyRecord {
    const current = this.require(keyId);
    if (!transitions[current.state].includes(next)) {
      throw new CustodyError("KEY_NOT_ACTIVE", `Invalid key state transition: ${current.state} -> ${next}`);
    }
    const updated = { ...current, state: next };
    this.#records.set(keyId, updated);
    return { ...updated };
  }

  async authorizeUse(keyId: string, purpose: KeyPurpose): Promise<ProviderKeyDescriptor> {
    const record = this.require(keyId);
    if (record.state !== "ACTIVE") throw new CustodyError("KEY_NOT_ACTIVE", "Only ACTIVE keys may be used");
    if (record.descriptor.purpose !== purpose) {
      throw new CustodyError("PURPOSE_MISMATCH", "Key purpose does not authorize this operation");
    }
    return { ...record.descriptor };
  }

  async destroy(keyId: string, approval: KeyApprovalEvidence): Promise<ManagedKeyRecord> {
    const record = this.require(keyId);
    validateApproval(approval, "DESTROY", [keyId], this.now());
    if (record.state !== "RETIRING" && record.state !== "COMPROMISED" && record.state !== "PENDING") {
      throw new CustodyError("KEY_NOT_ACTIVE", "Key must be PENDING, RETIRING or COMPROMISED before destruction");
    }
    let result: { readonly confirmed: boolean };
    try {
      result = await this.provider.destroyKey(record.descriptor.providerKeyRef, approval.evidenceId);
    } catch {
      throw new CustodyError("PROVIDER_FAILURE", "Provider destruction failed; key state was not changed");
    }
    if (!result.confirmed) {
      throw new CustodyError("DESTRUCTION_UNCONFIRMED", "Provider did not confirm key destruction");
    }
    return this.transition(keyId, "DESTROYED");
  }

  async rotate(
    keyId: string,
    approval: KeyApprovalEvidence,
    overlapEndsAt: number,
    idempotencyKey: string,
  ): Promise<KeyRotationResult> {
    const previous = this.require(keyId);
    validateApproval(approval, "ROTATE", [keyId], this.now());
    if (previous.state !== "ACTIVE" || !Number.isSafeInteger(overlapEndsAt) || overlapEndsAt <= this.now()) {
      throw new CustodyError("INVALID_REQUEST", "Rotation requires an ACTIVE key and a future overlap end");
    }
    const request: KeyGenerationRequest = {
      algorithm: previous.descriptor.algorithm,
      purpose: previous.descriptor.purpose,
      extractable: false,
      idempotencyKey,
    };
    const created = await this.create(request);
    const activeReplacement = this.transition(created.descriptor.keyId, "ACTIVE");
    this.#records.set(keyId, { ...previous, state: "RETIRING", replacedBy: activeReplacement.descriptor.keyId });
    const linkedReplacement = { ...activeReplacement, replaces: keyId };
    this.#records.set(linkedReplacement.descriptor.keyId, linkedReplacement);
    return { previousKeyId: keyId, replacement: { ...linkedReplacement }, overlapEndsAt };
  }

  private require(keyId: string): ManagedKeyRecord {
    const record = this.#records.get(keyId);
    if (!record) throw new CustodyError("KEY_NOT_FOUND", "Managed key was not found");
    return record;
  }
}
