export type ConsequentialOperation =
  | "KEY_ROTATE" | "KEY_DESTROY" | "TRUST_ANCHOR_CHANGE"
  | "POLICY_CHANGE" | "REVOCATION_OVERRIDE" | "PRODUCTION_DEPLOY";

export type ApprovalDecision = "APPROVE" | "DENY";

export interface AuthorizationRequest {
  readonly schema: "C1-AUTH-REQUEST/v1";
  readonly authorizationId: string;
  readonly operation: ConsequentialOperation;
  readonly targetIds: readonly string[];
  readonly requestDigest: string;
  readonly requesterId: string;
  readonly policyVersion: string;
  readonly issuedAt: number;
  readonly expiresAt: number;
  readonly nonce: string;
}

export interface SignedApproval {
  readonly schema: "C1-SIGNED-APPROVAL/v1";
  readonly authorizationId: string;
  readonly requestDigest: string;
  readonly policyVersion: string;
  readonly approverId: string;
  readonly approverKeyId: string;
  readonly role: string;
  readonly decision: ApprovalDecision;
  readonly issuedAt: number;
  readonly expiresAt: number;
  readonly signature: Uint8Array;
}

export interface AuthorizationPolicy {
  readonly policyVersion: string;
  readonly operation: ConsequentialOperation;
  readonly allowedApproverRoles: readonly string[];
  readonly requiredApprovals: number;
  readonly maximumLifetimeSeconds: number;
}

export interface ApprovalSignatureVerifier {
  verify(input: {
    readonly keyId: string;
    readonly message: Uint8Array;
    readonly signature: Uint8Array;
    readonly at: number;
  }): Promise<boolean>;
}

export interface AuthorizationDecision {
  readonly authorized: boolean;
  readonly code:
    | "AUTHORIZED" | "INVALID_REQUEST" | "POLICY_MISMATCH"
    | "EXPIRED" | "NOT_YET_VALID" | "DENIED"
    | "INSUFFICIENT_QUORUM" | "DUPLICATE_APPROVER"
    | "SELF_APPROVAL" | "INVALID_SIGNATURE" | "REPLAY";
  readonly authorizationId: string;
  readonly evidenceDigest: string;
  readonly approvedBy: readonly string[];
}

export interface AuditEvent {
  readonly sequence: number;
  readonly timestamp: number;
  readonly actorId: string;
  readonly action: string;
  readonly targetId: string;
  readonly authorizationId: string;
  readonly outcome: "SUCCESS" | "FAILURE" | "DENIED";
  readonly metadataDigest: string;
  readonly previousHash: string;
  readonly eventHash: string;
}

export interface AuditAppendStore {
  append(expectedSequence: number, event: AuditEvent): Promise<void>;
  readAll(): Promise<readonly AuditEvent[]>;
}
