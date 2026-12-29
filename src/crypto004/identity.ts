import { canonicalBytes } from "../core/canonical.js";
import { domainHash } from "../core/hash.js";
import type { IdentityPayloadV1, SignedIdentityV1 } from "./contracts.js";

const KEY_ID_DOMAIN = "C1-IDENTITY/KEY-ID/v1";
const IDENTITY_DOMAIN = "C1-IDENTITY/PAYLOAD/v1";

function nonEmpty(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

export function deriveIdentityKeyId(algorithm: IdentityPayloadV1["algorithm"], publicKey: Uint8Array): string {
  if (!(publicKey instanceof Uint8Array) || publicKey.length === 0) {
    throw new TypeError("Public key must be a non-empty Uint8Array");
  }
  const descriptor = canonicalBytes({ algorithm, publicKey: Buffer.from(publicKey).toString("base64") });
  return `sha3-256:${domainHash(KEY_ID_DOMAIN, descriptor).toString("hex")}`;
}

/** Signature bytes are deliberately excluded from the signed payload. */
export function encodeIdentityPayload(payload: IdentityPayloadV1): Uint8Array {
  return Buffer.concat([Buffer.from(IDENTITY_DOMAIN, "utf8"), Buffer.from([0]), canonicalBytes(payload)]);
}

export type IdentityValidationResult =
  | { readonly valid: true }
  | { readonly valid: false; readonly code:
      | "INVALID_SCHEMA" | "INVALID_FIELDS" | "INVALID_VALIDITY" | "ROLE_MISMATCH"
      | "PURPOSE_MISMATCH" | "POLICY_MISMATCH" | "KEY_ID_MISMATCH" | "INVALID_KEY_ENCODING" };

export function validateIdentityMetadata(
  identity: SignedIdentityV1,
  context: {
    readonly nowUnixSeconds: number;
    readonly requiredRole: IdentityPayloadV1["role"];
    readonly requiredPurpose: string;
    readonly requiredPolicyVersion: string;
  },
): IdentityValidationResult {
  const p = identity?.payload;
  if (!p || p.schema !== "C1-IDENTITY" || p.version !== 1 || p.algorithm !== "ML-DSA-65") {
    return { valid: false, code: "INVALID_SCHEMA" };
  }
  if (![p.subject, p.keyId, p.purpose, p.issuer, p.policyVersion, identity.signature].every(nonEmpty) ||
      !nonEmpty(p.publicKey)) return { valid: false, code: "INVALID_FIELDS" };
  if (!Number.isSafeInteger(p.notBefore) || !Number.isSafeInteger(p.notAfter) ||
      p.notBefore < 0 || p.notAfter <= p.notBefore ||
      !Number.isSafeInteger(context.nowUnixSeconds) ||
      context.nowUnixSeconds < p.notBefore || context.nowUnixSeconds >= p.notAfter) {
    return { valid: false, code: "INVALID_VALIDITY" };
  }
  if (p.role !== context.requiredRole) return { valid: false, code: "ROLE_MISMATCH" };
  if (p.purpose !== context.requiredPurpose) return { valid: false, code: "PURPOSE_MISMATCH" };
  if (p.policyVersion !== context.requiredPolicyVersion) return { valid: false, code: "POLICY_MISMATCH" };
  try {
    const publicKey = Buffer.from(p.publicKey, "base64");
    if (publicKey.length !== 1952 || publicKey.toString("base64") !== p.publicKey) {
      return { valid: false, code: "INVALID_KEY_ENCODING" };
    }
    if (deriveIdentityKeyId(p.algorithm, publicKey) !== p.keyId) {
      return { valid: false, code: "KEY_ID_MISMATCH" };
    }
  } catch {
    return { valid: false, code: "INVALID_KEY_ENCODING" };
  }
  return { valid: true };
}
