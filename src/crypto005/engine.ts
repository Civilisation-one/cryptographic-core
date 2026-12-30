import { canonicalBytes } from "../core/canonical.js";
import type { IdentityPayloadV1 } from "../crypto004/contracts.js";
import { validateIdentityMetadata, encodeIdentityPayload } from "../crypto004/identity.js";
import type { RevocationSnapshotV1, IssuerCredentialV1, RevocationSnapshotProvider, TrustAnchorV1, TrustDecision, TrustFailureCode, TrustSignatureVerifier, TrustVerificationInput } from "./contracts.js";
const CRED_DOMAIN="C1-CRYPTO-005/ISSUER-CREDENTIAL/v1";
const REV_DOMAIN="C1-CRYPTO-005/REVOCATION-SNAPSHOT/v1";
const MAX_CHAIN=8;
function decode(value:string):Uint8Array|null { try { const b=Buffer.from(value,"base64"); return b.length>0&&b.toString("base64")===value?b:null; } catch { return null; } }
function encode(domain:string,value:unknown):Uint8Array { return Buffer.concat([Buffer.from(domain),Buffer.from([0]),canonicalBytes(value)]); }
export function encodeIssuerCredential(c:IssuerCredentialV1):Uint8Array { const {signature:_s,...p}=c; return encode(CRED_DOMAIN,p); }
export function encodeRevocationSnapshot(s:RevocationSnapshotV1):Uint8Array { const {signature:_s,...p}=s; return encode(REV_DOMAIN,p); }
function fail(code:TrustFailureCode,detail:string):TrustDecision { return {trusted:false,code,detail}; }

export class TrustChainEngine {
 readonly #anchors:ReadonlyMap<string,TrustAnchorV1>;
 readonly #verifier:TrustSignatureVerifier;
 readonly #revocations:RevocationSnapshotProvider;
 readonly #lastSequence=new Map<string,number>();
 constructor(o:{trustAnchors:readonly TrustAnchorV1[];verifier:TrustSignatureVerifier;revocations:RevocationSnapshotProvider}) {
  this.#anchors=new Map(o.trustAnchors.map(a=>[a.issuerId,a]));
  if(this.#anchors.size!==o.trustAnchors.length) throw new TypeError("Duplicate trust anchor issuerId");
  this.#verifier=o.verifier; this.#revocations=o.revocations;
 }
 async verify(input:TrustVerificationInput):Promise<TrustDecision> {
  const {identity,issuerChain,nowUnixSeconds}=input;
  if(!Number.isSafeInteger(nowUnixSeconds)||nowUnixSeconds<0||!Array.isArray(issuerChain)) return fail("INVALID_INPUT","Invalid verification time or issuer chain");
  if(issuerChain.length>MAX_CHAIN) return fail("CHAIN_TOO_LONG","Issuer chain exceeds configured maximum");
  const metadata=validateIdentityMetadata(identity,{nowUnixSeconds,requiredRole:input.requiredRole,requiredPurpose:input.requiredPurpose,requiredPolicyVersion:input.requiredPolicyVersion});
  if(!metadata.valid) return fail("IDENTITY_INVALID",metadata.code);
  let expectedSubject=identity.payload.issuer;
  let signerKey:Uint8Array|null=null, signerId="", signerRoles:readonly string[]=[], signerPurposes:readonly string[]=[];
  const seen=new Set<string>();
  let anchorId="";
  for(let i=0;i<issuerChain.length;i++) {
   const c=issuerChain[i]!;
   if(c.subjectIssuerId!==expectedSubject) return fail("ISSUER_MISMATCH","Credential does not delegate the expected issuer identity");
   if(seen.has(c.subjectIssuerId)||seen.has(c.issuerId)) return fail("CHAIN_CYCLE","Issuer chain contains a cycle");
   seen.add(c.subjectIssuerId);
   if(c.schema!=="C1-ISSUER-CREDENTIAL"||c.version!==1||c.algorithm!=="ML-DSA-65"||
      !Number.isSafeInteger(c.notBefore)||!Number.isSafeInteger(c.notAfter)||c.notAfter<=c.notBefore||
      !Number.isSafeInteger(c.maxDelegationDepth)||c.maxDelegationDepth<0||
      !Array.isArray(c.allowedRoles)||!Array.isArray(c.allowedPurposes)||typeof c.signature!=="string")
     return fail("INVALID_CREDENTIAL","Issuer credential fields are invalid");
   if(nowUnixSeconds<c.notBefore) return fail("ISSUER_NOT_YET_VALID",c.subjectIssuerId);
   if(nowUnixSeconds>=c.notAfter) return fail("ISSUER_EXPIRED",c.subjectIssuerId);
   if(i===0) {
    if(!c.allowedRoles.includes(identity.payload.role)) return fail("ROLE_NOT_AUTHORIZED","Direct issuer does not authorize identity role");
    if(!c.allowedPurposes.includes(identity.payload.purpose)) return fail("PURPOSE_NOT_AUTHORIZED","Direct issuer does not authorize identity purpose");
   } else {
    if(!signerRoles.every(r=>c.allowedRoles.includes(r))||!signerPurposes.every(p=>c.allowedPurposes.includes(p))||
       (issuerChain[i-1]!).maxDelegationDepth>=c.maxDelegationDepth)
      return fail("INVALID_CREDENTIAL","Delegated issuer exceeds parent authority");
   }
   const childKey=decode(c.publicKey), sig=decode(c.signature);
   if(!childKey||childKey.length!==1952||!sig) return fail("INVALID_CREDENTIAL","Issuer public key or signature encoding is invalid");
   // The next certificate's public key is the signer key; the root anchor signs the final certificate.
   if(i+1<issuerChain.length) {
    const parent=issuerChain[i+1]!;
    if(parent.subjectIssuerId!==c.issuerId) return fail("ISSUER_MISMATCH","Issuer chain linkage is broken");
    const parentKey=decode(parent.publicKey);
    if(!parentKey||parentKey.length!==1952) return fail("INVALID_CREDENTIAL","Parent issuer public key is invalid");
    if(!(await this.#verifier.verify({algorithm:"ML-DSA-65",publicKey:parentKey,message:encodeIssuerCredential(c),signature:sig})))
      return fail("INVALID_SIGNATURE","Issuer credential signature verification failed");
   } else {
    const anchor=this.#anchors.get(c.issuerId);
    if(!anchor) return fail("UNKNOWN_TRUST_ANCHOR","Chain does not terminate at a configured root");
    const rootKey=decode(anchor.publicKey);
    if(anchor.algorithm!=="ML-DSA-65"||!rootKey||rootKey.length!==1952) return fail("INVALID_CREDENTIAL","Trust anchor key is invalid");
    if(nowUnixSeconds<anchor.notBefore) return fail("ISSUER_NOT_YET_VALID","Trust anchor is not yet valid");
    if(nowUnixSeconds>=anchor.notAfter) return fail("ISSUER_EXPIRED","Trust anchor has expired");
    if(!c.allowedRoles.every((role: IdentityPayloadV1["role"])=>anchor.allowedRoles.includes(role))||!c.allowedPurposes.every((purpose: string)=>anchor.allowedPurposes.includes(purpose)))
      return fail("INVALID_CREDENTIAL","Root-signed delegation exceeds trust-anchor scope");
    if(!anchor.allowedRoles.includes(identity.payload.role)) return fail("ROLE_NOT_AUTHORIZED","Root anchor policy does not cover requested identity role");
    if(!anchor.allowedPurposes.includes(identity.payload.purpose)) return fail("PURPOSE_NOT_AUTHORIZED","Root anchor policy does not cover requested identity purpose");
    if(!(await this.#verifier.verify({algorithm:"ML-DSA-65",publicKey:rootKey,message:encodeIssuerCredential(c),signature:sig})))
      return fail("INVALID_SIGNATURE","Root issuer credential signature verification failed");
    anchorId=anchor.issuerId;
   }
   if(i===0) { signerKey=childKey; signerId=c.subjectIssuerId; }
   expectedSubject=c.issuerId; signerRoles=c.allowedRoles; signerPurposes=c.allowedPurposes;
  }
  if(issuerChain.length===0) {
   const anchor=this.#anchors.get(identity.payload.issuer);
   if(!anchor) return fail("UNKNOWN_TRUST_ANCHOR","Identity issuer is not a configured root anchor");
   const key=decode(anchor.publicKey);
   if(!key||key.length!==1952||nowUnixSeconds<anchor.notBefore||nowUnixSeconds>=anchor.notAfter) return fail("INVALID_CREDENTIAL","Root anchor key or validity is invalid");
   if(!anchor.allowedRoles.includes(identity.payload.role)) return fail("ROLE_NOT_AUTHORIZED","Root does not authorize role");
   if(!anchor.allowedPurposes.includes(identity.payload.purpose)) return fail("PURPOSE_NOT_AUTHORIZED","Root does not authorize purpose");
   signerKey=key; signerId=anchor.issuerId; anchorId=anchor.issuerId;
  }
  if(!signerKey||!anchorId||signerId!==identity.payload.issuer) return fail("UNKNOWN_TRUST_ANCHOR","Issuer chain did not resolve to the identity issuer");
  const identitySig=decode(identity.signature);
  if(!identitySig||!(await this.#verifier.verify({algorithm:"ML-DSA-65",publicKey:signerKey,message:encodeIdentityPayload(identity.payload),signature:identitySig})))
   return fail("INVALID_SIGNATURE","Identity signature verification failed");
  let snapshot:RevocationSnapshotV1;
  try { snapshot=await this.#revocations.getLatest(); } catch { return fail("REVOCATION_UNAVAILABLE","Revocation source unavailable; trust denied"); }
  if(snapshot.schema!=="C1-REVOCATION-SNAPSHOT"||snapshot.version!==1||snapshot.authorityId!==anchorId||
     !Number.isSafeInteger(snapshot.sequence)||snapshot.sequence<1||!Number.isSafeInteger(snapshot.thisUpdate)||
     !Number.isSafeInteger(snapshot.nextUpdate)||snapshot.nextUpdate<=snapshot.thisUpdate||
     !Array.isArray(snapshot.revokedKeyIds)||!Array.isArray(snapshot.suspendedKeyIds))
   return fail("REVOCATION_INVALID","Revocation snapshot structure or authority is invalid");
  if(snapshot.thisUpdate>nowUnixSeconds) return fail("REVOCATION_FROM_FUTURE","Revocation snapshot is future-dated");
  if(snapshot.nextUpdate<=nowUnixSeconds) return fail("REVOCATION_STALE","Revocation snapshot has expired");
  const previous=this.#lastSequence.get(anchorId)??0;
  if(snapshot.sequence<previous) return fail("REVOCATION_ROLLBACK","Revocation sequence moved backwards");
  const root=decode(this.#anchors.get(anchorId)!.publicKey), revSig=decode(snapshot.signature);
  if(!root||!revSig||!(await this.#verifier.verify({algorithm:"ML-DSA-65",publicKey:root,message:encodeRevocationSnapshot(snapshot),signature:revSig})))
   return fail("INVALID_SIGNATURE","Revocation snapshot signature verification failed");
  this.#lastSequence.set(anchorId,Math.max(previous,snapshot.sequence));
  if(snapshot.revokedKeyIds.includes(identity.payload.keyId)) return fail("KEY_REVOKED","Identity key is listed as revoked");
  if(snapshot.suspendedKeyIds.includes(identity.payload.keyId)) return fail("KEY_SUSPENDED","Identity key is listed as suspended");
  return {trusted:true,anchorId,chainLength:issuerChain.length,revocationSequence:snapshot.sequence,checkedAt:nowUnixSeconds};
 }
}
