import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { canonicalJson } from "../src/core/canonical.js";
import { sha3_256, domainHash } from "../src/core/hash.js";
import { decryptAes256Gcm, encryptAes256Gcm } from "../src/core/aes-gcm.js";
import { verifyThreshold, type ThresholdPolicy } from "../src/core/authorization.js";

test("canonical JSON sorts object keys deterministically", () => {
  assert.equal(canonicalJson({ z: 1, a: 2 }), canonicalJson({ a: 2, z: 1 }));
});

test("canonical JSON rejects undefined and non-finite numbers", () => {
  assert.throws(() => canonicalJson({ x: undefined }));
  assert.throws(() => canonicalJson({ x: Number.NaN }));
});

test("SHA3-256 matches empty-message known answer", () => {
  assert.equal(sha3_256(new Uint8Array()).toString("hex"),
    "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");
});

test("domain separation changes digest", () => {
  const data = Buffer.from("same payload");
  assert.notDeepEqual(domainHash("C1/A", data), domainHash("C1/B", data));
});

test("AES-256-GCM round-trips plaintext and AAD", () => {
  const key = randomBytes(32);
  const plaintext = Buffer.from("Civilisation.One protected record");
  const aad = Buffer.from("identity:member-001");
  const envelope = encryptAes256Gcm(key, plaintext, aad);
  assert.deepEqual(decryptAes256Gcm(key, envelope, aad), plaintext);
});

test("AES-256-GCM rejects modified ciphertext", () => {
  const key = randomBytes(32);
  const envelope = encryptAes256Gcm(key, Buffer.from("secret"));
  const changed = { ...envelope, ciphertext: Buffer.from("attacker").toString("base64") };
  assert.throws(() => decryptAes256Gcm(key, changed));
});

test("AES-256-GCM rejects modified AAD", () => {
  const key = randomBytes(32);
  const envelope = encryptAes256Gcm(key, Buffer.from("secret"), Buffer.from("A"));
  assert.throws(() => decryptAes256Gcm(key, envelope, Buffer.from("B")), /AAD_MISMATCH/);
});

test("AES-256-GCM rejects incorrect key size", () => {
  assert.throws(() => encryptAes256Gcm(randomBytes(16), Buffer.from("x")));
});

const policy: ThresholdPolicy = {
  policyId: "test-policy", version: 1, threshold: 2,
  authorizedSigners: ["alice", "bob", "carol"]
};

test("threshold authorization accepts distinct valid approvals", () => {
  assert.equal(verifyThreshold("action-1", policy, [
    { signerId: "alice", actionDigest: "action-1", policyVersion: 1, valid: true },
    { signerId: "bob", actionDigest: "action-1", policyVersion: 1, valid: true }
  ]), true);
});

test("threshold authorization rejects insufficient approvals", () => {
  assert.equal(verifyThreshold("action-1", policy, [
    { signerId: "alice", actionDigest: "action-1", policyVersion: 1, valid: true }
  ]), false);
});

test("threshold authorization rejects duplicates and wrong action", () => {
  assert.equal(verifyThreshold("action-1", policy, [
    { signerId: "alice", actionDigest: "action-1", policyVersion: 1, valid: true },
    { signerId: "alice", actionDigest: "action-1", policyVersion: 1, valid: true },
    { signerId: "bob", actionDigest: "other-action", policyVersion: 1, valid: true }
  ]), false);
});

test("threshold authorization rejects unauthorized signers", () => {
  assert.equal(verifyThreshold("action-1", policy, [
    { signerId: "mallory", actionDigest: "action-1", policyVersion: 1, valid: true },
    { signerId: "alice", actionDigest: "action-1", policyVersion: 1, valid: true }
  ]), false);
});
