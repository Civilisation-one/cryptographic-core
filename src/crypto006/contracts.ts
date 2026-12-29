export type KeyPurpose =
  | "IDENTITY_SIGNING"
  | "HANDSHAKE_SIGNING"
  | "KEY_ENCAPSULATION"
  | "DATA_ENCRYPTION"
  | "AUDIT_SIGNING";

export type ManagedKeyState =
  | "PENDING" | "ACTIVE" | "SUSPENDED" | "RETIRING" | "DESTROYED" | "COMPROMISED";

export interface KeyGenerationRequest {
  readonly algorithm: string;
  readonly purpose: KeyPurpose;
  readonly extractable: false;
  readonly idempotencyKey: string;
}

export interface ProviderKeyDescriptor {
  readonly keyId: string;
  readonly providerKeyRef: string;
  readonly algorithm: string;
  readonly purpose: KeyPurpose;
  readonly publicKey?: Uint8Array;
  readonly extractable: false;
}

export interface KeyCustodyProvider {
  generateKey(request: KeyGenerationRequest): Promise<ProviderKeyDescriptor>;
  destroyKey(providerKeyRef: string, idempotencyKey: string): Promise<{ readonly confirmed: boolean }>;
  sign?(providerKeyRef: string, message: Uint8Array): Promise<Uint8Array>;
}

export interface KeyApprovalEvidence {
  readonly operation: "ROTATE" | "DESTROY";
  readonly targetKeyIds: readonly string[];
  readonly requesterId: string;
  readonly approverIds: readonly string[];
  readonly requiredApprovals: number;
  readonly issuedAt: number;
  readonly expiresAt: number;
  readonly evidenceId: string;
}

export interface ManagedKeyRecord {
  readonly descriptor: ProviderKeyDescriptor;
  readonly state: ManagedKeyState;
  readonly createdAt: number;
  readonly replacedBy?: string;
  readonly replaces?: string;
}

export interface KeyRotationResult {
  readonly previousKeyId: string;
  readonly replacement: ManagedKeyRecord;
  readonly overlapEndsAt: number;
}
