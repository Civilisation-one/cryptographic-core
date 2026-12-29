export type IdentityRole = "client" | "server" | "service";

export interface IdentityPayloadV1 {
  readonly schema: "C1-IDENTITY";
  readonly version: 1;
  readonly subject: string;
  readonly keyId: string;
  readonly role: IdentityRole;
  readonly purpose: string;
  readonly issuer: string;
  readonly notBefore: number;
  readonly notAfter: number;
  readonly policyVersion: string;
  readonly algorithm: "ML-DSA-65";
  readonly publicKey: string;
}

export interface SignedIdentityV1 {
  readonly payload: IdentityPayloadV1;
  readonly signature: string;
}

export type IdentityLifecycleState =
  | "PENDING" | "ACTIVE" | "SUSPENDED" | "RETIRING" | "REVOKED" | "COMPROMISED";

export type RevocationReason =
  | "SUPERSEDED" | "USER_REQUESTED" | "POLICY_VIOLATION" | "ISSUER_WITHDRAWN"
  | "SUSPECTED_COMPROMISE" | "CONFIRMED_COMPROMISE" | "ADMINISTRATIVE_ERROR";

export interface RevocationRecord {
  readonly keyId: string;
  readonly issuer: string;
  readonly reason: RevocationReason;
  readonly effectiveAt: number;
  readonly sequence: number;
  readonly nextUpdate: number;
  readonly authoritySignature: string;
}

export interface RevocationStatusProvider {
  getStatus(keyId: string): Promise<{
    readonly status: "GOOD" | "REVOKED" | "SUSPENDED" | "UNKNOWN";
    readonly thisUpdate: number;
    readonly nextUpdate: number;
    readonly sequence: number;
  }>;
}

export interface IdentitySignatureVerifier {
  verifyIssuerSignature(issuerId: string, payload: Uint8Array, signature: Uint8Array): Promise<boolean>;
}

export interface IdentityIssuanceApproval {
  readonly requestId: string;
  readonly subject: string;
  readonly requestedRole: IdentityRole;
  readonly purpose: string;
  readonly policyVersion: string;
  readonly approverIds: readonly string[];
  readonly requiredApprovals: number;
  readonly approvedAt: number;
  readonly expiresAt: number;
}

export interface KeyRotationRecord {
  readonly subject: string;
  readonly previousKeyId: string;
  readonly replacementKeyId: string;
  readonly approvedBy: readonly string[];
  readonly effectiveAt: number;
  readonly overlapEndsAt: number;
}
