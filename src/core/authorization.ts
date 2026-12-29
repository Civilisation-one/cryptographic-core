export interface Approval {
  signerId: string;
  actionDigest: string;
  policyVersion: number;
  valid: boolean;
}

export interface ThresholdPolicy {
  policyId: string;
  version: number;
  threshold: number;
  authorizedSigners: readonly string[];
}

export function verifyThreshold(
  actionDigest: string,
  policy: ThresholdPolicy,
  approvals: readonly Approval[]
): boolean {
  if (!actionDigest || !Number.isSafeInteger(policy.version) || policy.version < 1) return false;
  if (!Number.isSafeInteger(policy.threshold) || policy.threshold < 1) return false;
  const allowed = new Set(policy.authorizedSigners);
  if (allowed.size !== policy.authorizedSigners.length || policy.threshold > allowed.size) return false;
  const accepted = new Set<string>();
  for (const approval of approvals) {
    if (approval.valid && approval.actionDigest === actionDigest &&
        approval.policyVersion === policy.version && allowed.has(approval.signerId)) {
      accepted.add(approval.signerId);
    }
  }
  return accepted.size >= policy.threshold;
}
