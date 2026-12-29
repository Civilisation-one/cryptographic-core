import type { IdentityPayloadV1, SignedIdentityV1 } from "../crypto004/contracts.js";
export interface TrustAnchorV1 {
  readonly issuerId:string; readonly algorithm:"ML-DSA-65"; readonly publicKey:string;
  readonly allowedRoles:readonly IdentityPayloadV1["role"][]; readonly allowedPurposes:readonly string[];
  readonly notBefore:number; readonly notAfter:number;
}
export interface IssuerCredentialV1 {
  readonly schema:"C1-ISSUER-CREDENTIAL"; readonly version:1;
  /** Signer (parent issuer) ID. */ readonly issuerId:string;
  /** Delegated issuer ID whose public key is in this credential. */ readonly subjectIssuerId:string;
  readonly algorithm:"ML-DSA-65"; readonly publicKey:string;
  readonly allowedRoles:readonly IdentityPayloadV1["role"][]; readonly allowedPurposes:readonly string[];
  readonly notBefore:number; readonly notAfter:number; readonly maxDelegationDepth:number; readonly signature:string;
}
export interface RevocationSnapshotV1 {
  readonly schema:"C1-REVOCATION-SNAPSHOT"; readonly version:1; readonly authorityId:string;
  readonly sequence:number; readonly thisUpdate:number; readonly nextUpdate:number;
  readonly revokedKeyIds:readonly string[]; readonly suspendedKeyIds:readonly string[]; readonly signature:string;
}
export interface TrustSignatureVerifier {
  verify(input:{readonly algorithm:"ML-DSA-65";readonly publicKey:Uint8Array;readonly message:Uint8Array;readonly signature:Uint8Array}):Promise<boolean>;
}
export interface RevocationSnapshotProvider { getLatest():Promise<RevocationSnapshotV1>; }
export type TrustFailureCode =
 "INVALID_INPUT"|"UNKNOWN_TRUST_ANCHOR"|"CHAIN_TOO_LONG"|"CHAIN_CYCLE"|"ISSUER_MISMATCH"|
 "INVALID_CREDENTIAL"|"INVALID_SIGNATURE"|"ISSUER_NOT_YET_VALID"|"ISSUER_EXPIRED"|
 "ROLE_NOT_AUTHORIZED"|"PURPOSE_NOT_AUTHORIZED"|"IDENTITY_INVALID"|"REVOCATION_UNAVAILABLE"|
 "REVOCATION_INVALID"|"REVOCATION_STALE"|"REVOCATION_FROM_FUTURE"|"REVOCATION_ROLLBACK"|
 "KEY_REVOKED"|"KEY_SUSPENDED";
export type TrustDecision =
 | {readonly trusted:true;readonly anchorId:string;readonly chainLength:number;readonly revocationSequence:number;readonly checkedAt:number}
 | {readonly trusted:false;readonly code:TrustFailureCode;readonly detail:string};
export interface TrustVerificationInput {
 readonly identity:SignedIdentityV1; /** Ordered direct issuer first, root-most delegated issuer last. */
 readonly issuerChain:readonly IssuerCredentialV1[]; readonly nowUnixSeconds:number;
 readonly requiredRole:IdentityPayloadV1["role"]; readonly requiredPurpose:string; readonly requiredPolicyVersion:string;
}