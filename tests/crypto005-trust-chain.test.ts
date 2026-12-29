import test from "node:test";
import assert from "node:assert/strict";
import {deriveIdentityKeyId} from "../src/crypto004/identity.js";
import type {SignedIdentityV1} from "../src/crypto004/contracts.js";
import type {IssuerCredentialV1,RevocationSnapshotV1,TrustAnchorV1} from "../src/crypto005/contracts.js";
import {TrustChainEngine} from "../src/crypto005/engine.js";
const now=1_850_000_000, b64=(b:Uint8Array)=>Buffer.from(b).toString("base64");
const rootKey=new Uint8Array(1952).fill(1),issuerKey=new Uint8Array(1952).fill(2),memberKey=new Uint8Array(1952).fill(3);
const anchor:TrustAnchorV1={issuerId:"root-01",algorithm:"ML-DSA-65",publicKey:b64(rootKey),allowedRoles:["client","server","service"],allowedPurposes:["node","wallet"],notBefore:now-100,notAfter:now+100000};
const credential:IssuerCredentialV1={schema:"C1-ISSUER-CREDENTIAL",version:1,issuerId:"root-01",subjectIssuerId:"issuer-01",algorithm:"ML-DSA-65",publicKey:b64(issuerKey),allowedRoles:["client"],allowedPurposes:["node"],notBefore:now-100,notAfter:now+50000,maxDelegationDepth:0,signature:b64(new Uint8Array([9]))};
const identity:SignedIdentityV1={payload:{schema:"C1-IDENTITY",version:1,subject:"member-opaque",keyId:deriveIdentityKeyId("ML-DSA-65",memberKey),role:"client",purpose:"node",issuer:"issuer-01",notBefore:now-50,notAfter:now+10000,policyVersion:"policy-1",algorithm:"ML-DSA-65",publicKey:b64(memberKey)},signature:b64(new Uint8Array([8]))};
const snapshot:RevocationSnapshotV1={schema:"C1-REVOCATION-SNAPSHOT",version:1,authorityId:"root-01",sequence:1,thisUpdate:now-10,nextUpdate:now+500,revokedKeyIds:[],suspendedKeyIds:[],signature:b64(new Uint8Array([7]))};
const verifier={verify:async()=>true}; // Test double only; no cryptographic assurance.
const input={identity,issuerChain:[credential],nowUnixSeconds:now,requiredRole:"client" as const,requiredPurpose:"node",requiredPolicyVersion:"policy-1"};
function engine(getLatest=async()=>snapshot){return new TrustChainEngine({trustAnchors:[anchor],verifier,revocations:{getLatest}});}
test("accepts valid trust flow with fresh revocation data (test verifier only)",async()=>{assert.equal((await engine().verify(input)).trusted,true);});
test("rejects unknown root",async()=>{const r=await engine().verify({...input,issuerChain:[{...credential,issuerId:"unknown"}]});assert.equal(r.trusted,false);if(!r.trusted)assert.equal(r.code,"UNKNOWN_TRUST_ANCHOR");});
test("rejects delegated authority escalation",async()=>{const r=await engine().verify({...input,issuerChain:[{...credential,allowedPurposes:["node","wallet"]}]});assert.equal(r.trusted,false);if(!r.trusted)assert.equal(r.code,"INVALID_CREDENTIAL");});
test("rejects revoked identity",async()=>{const r=await engine(async()=>({...snapshot,revokedKeyIds:[identity.payload.keyId]})).verify(input);assert.equal(r.trusted,false);if(!r.trusted)assert.equal(r.code,"KEY_REVOKED");});
test("rejects stale snapshot",async()=>{const r=await engine(async()=>({...snapshot,nextUpdate:now})).verify(input);assert.equal(r.trusted,false);if(!r.trusted)assert.equal(r.code,"REVOCATION_STALE");});
test("rejects future snapshot",async()=>{const r=await engine(async()=>({...snapshot,thisUpdate:now+1})).verify(input);assert.equal(r.trusted,false);if(!r.trusted)assert.equal(r.code,"REVOCATION_FROM_FUTURE");});
test("fails closed when revocation source is unavailable",async()=>{const r=await engine(async()=>{throw Error("offline");}).verify(input);assert.equal(r.trusted,false);if(!r.trusted)assert.equal(r.code,"REVOCATION_UNAVAILABLE");});
test("rejects revocation sequence rollback",async()=>{let n=0;const r=engine(async()=>++n===1?{...snapshot,sequence:5}:snapshot);assert.equal((await r.verify(input)).trusted,true);const second=await r.verify(input);assert.equal(second.trusted,false);if(!second.trusted)assert.equal(second.code,"REVOCATION_ROLLBACK");});
