import { canonicalBytes } from "../core/canonical.js";
import { domainHash } from "../core/hash.js";
import type {
  ApprovalSignatureVerifier, AuthorizationDecision, AuthorizationPolicy,
  AuthorizationRequest, SignedApproval,
} from "./contracts.js";

const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString("hex");
const approvalPayload = (a: SignedApproval): Uint8Array => canonicalBytes({
  schema: a.schema, authorizationId: a.authorizationId, requestDigest: a.requestDigest,
  policyVersion: a.policyVersion, approverId: a.approverId, approverKeyId: a.approverKeyId,
  role: a.role, decision: a.decision, issuedAt: a.issuedAt, expiresAt: a.expiresAt,
});
export const encodeApprovalPayload = approvalPayload;

export function authorizationRequestDigest(request: AuthorizationRequest): string {
  return hex(domainHash("C1-CRYPTO-007/REQUEST/v1", canonicalBytes(request)));
}

export class AuthorizationEngine {
  readonly #usedNonces = new Set<string>();

  constructor(
    private readonly verifier: ApprovalSignatureVerifier,
    private readonly now: () => number = () => Math.floor(Date.now() / 1000),
  ) {}

  async evaluate(
    request: AuthorizationRequest,
    approvals: readonly SignedApproval[],
    policy: AuthorizationPolicy,
  ): Promise<AuthorizationDecision> {
    const deny = (code: AuthorizationDecision["code"], approvedBy: string[] = []): AuthorizationDecision => ({
      authorized: false, code, authorizationId: request.authorizationId || "INVALID",
      evidenceDigest: this.digest(request, approvals), approvedBy,
    });
    const now = this.now();
    if (
      request.schema !== "C1-AUTH-REQUEST/v1" || !request.authorizationId ||
      !request.operation || !request.targetIds.length ||
      new Set(request.targetIds).size !== request.targetIds.length ||
      !request.targetIds.every(Boolean) || !request.requestDigest ||
      !request.requesterId || !request.policyVersion || !request.nonce ||
      !Number.isSafeInteger(request.issuedAt) || !Number.isSafeInteger(request.expiresAt) ||
      !Number.isSafeInteger(now) || request.expiresAt <= request.issuedAt
    ) return deny("INVALID_REQUEST");
    if (request.issuedAt > now) return deny("NOT_YET_VALID");
    if (request.expiresAt <= now || request.expiresAt - request.issuedAt > policy.maximumLifetimeSeconds) return deny("EXPIRED");
    if (
      policy.operation !== request.operation || policy.policyVersion !== request.policyVersion ||
      !Number.isSafeInteger(policy.requiredApprovals) || policy.requiredApprovals < 1 ||
      !Number.isSafeInteger(policy.maximumLifetimeSeconds) || policy.maximumLifetimeSeconds < 1
    ) return deny("POLICY_MISMATCH");
    if (this.#usedNonces.has(request.nonce)) return deny("REPLAY");

    const seen = new Set<string>();
    const approved: string[] = [];
    for (const approval of approvals) {
      if (
        approval.schema !== "C1-SIGNED-APPROVAL/v1" ||
        approval.authorizationId !== request.authorizationId ||
        approval.requestDigest !== request.requestDigest ||
        approval.policyVersion !== request.policyVersion ||
        !approval.approverId || !approval.approverKeyId ||
        !policy.allowedApproverRoles.includes(approval.role) ||
        !Number.isSafeInteger(approval.issuedAt) || !Number.isSafeInteger(approval.expiresAt) ||
        approval.issuedAt > now || approval.expiresAt <= now ||
        approval.issuedAt < request.issuedAt || approval.expiresAt > request.expiresAt ||
        !(approval.signature instanceof Uint8Array) || approval.signature.length === 0
      ) return deny("POLICY_MISMATCH", approved);
      if (approval.approverId === request.requesterId) return deny("SELF_APPROVAL", approved);
      if (seen.has(approval.approverId)) return deny("DUPLICATE_APPROVER", approved);
      seen.add(approval.approverId);
      let valid = false;
      try {
        valid = await this.verifier.verify({
          keyId: approval.approverKeyId,
          message: approvalPayload(approval),
          signature: approval.signature,
          at: now,
        });
      } catch {
        return deny("INVALID_SIGNATURE", approved);
      }
      if (!valid) return deny("INVALID_SIGNATURE", approved);
      if (approval.decision === "DENY") return deny("DENIED", approved);
      if (approval.decision !== "APPROVE") return deny("POLICY_MISMATCH", approved);
      approved.push(approval.approverId);
    }
    if (approved.length < policy.requiredApprovals) return deny("INSUFFICIENT_QUORUM", approved);
    this.#usedNonces.add(request.nonce);
    return {
      authorized: true, code: "AUTHORIZED", authorizationId: request.authorizationId,
      evidenceDigest: this.digest(request, approvals), approvedBy: approved,
    };
  }

  private digest(request: AuthorizationRequest, approvals: readonly SignedApproval[]): string {
    return hex(domainHash("C1-CRYPTO-007/EVIDENCE/v1", canonicalBytes({
      request,
      approvals: approvals.map(approvalPayload).map((bytes) => hex(bytes)),
    })));
  }
}
