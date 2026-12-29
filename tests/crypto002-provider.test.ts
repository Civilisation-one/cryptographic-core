import test from "node:test";
import assert from "node:assert/strict";
import {
  ExperimentalNobleMlKem768,
  ExperimentalNobleMlDsa65,
  experimentalPqcProfile,
} from "../src/crypto002/noble-provider.experimental.js";

test("provider explicitly remains experimental and non-production", () => {
  assert.equal(experimentalPqcProfile.productionApproved, false);
  assert.equal(experimentalPqcProfile.constantTimeClaim, false);
  assert.equal(experimentalPqcProfile.independentAuditConfirmed, false);
});

test("ML-KEM-768 encapsulation and decapsulation agree", async () => {
  const kem = new ExperimentalNobleMlKem768();
  const keys = await kem.generateKeyPair();
  assert.equal(keys.publicKey.length, 1184);
  assert.equal(keys.privateKey.length, 2400);

  const encapsulated = await kem.encapsulate(keys.publicKey);
  assert.equal(encapsulated.ciphertext.length, 1088);
  assert.equal(encapsulated.sharedSecret.length, 32);

  const decapsulated = await kem.decapsulate(encapsulated.ciphertext, keys.privateKey);
  assert.deepEqual(decapsulated, encapsulated.sharedSecret);
});

test("ML-KEM-768 rejects malformed lengths before provider invocation", async () => {
  const kem = new ExperimentalNobleMlKem768();
  await assert.rejects(() => kem.encapsulate(new Uint8Array(10)), /exactly 1184 bytes/);
  await assert.rejects(() => kem.decapsulate(new Uint8Array(10), new Uint8Array(10)));
});

test("ML-DSA-65 signs and verifies; altered message fails", async () => {
  const dsa = new ExperimentalNobleMlDsa65();
  const keys = mlDsaKeyPair();
  const message = new TextEncoder().encode("Civilisation.One C1-CRYPTO-002 test");
  const signature = await dsa.sign(keys.secretKey, message);

  assert.equal(keys.publicKey.length, 1952);
  assert.equal(keys.secretKey.length, 4032);
  assert.equal(signature.length, 3309);
  assert.equal(await dsa.verify(keys.publicKey, message, signature), true);
  assert.equal(
    await dsa.verify(keys.publicKey, new TextEncoder().encode("altered message"), signature),
    false,
  );
});

test("ML-DSA-65 rejects malformed key and signature lengths", async () => {
  const dsa = new ExperimentalNobleMlDsa65();
  await assert.rejects(() => dsa.sign(new Uint8Array(4), new Uint8Array([1])));
  assert.equal(
    await dsa.verify(new Uint8Array(4), new Uint8Array([1]), new Uint8Array(4)),
    false,
  );
});

function mlDsaKeyPair(): { publicKey: Uint8Array; secretKey: Uint8Array } {
  // Use the same upstream API as the adapter; random production key generation.
  // Import is kept local to make the test's provider dependency explicit.
  return mlDsa65Keygen();
}

import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
function mlDsa65Keygen(): { publicKey: Uint8Array; secretKey: Uint8Array } {
  return ml_dsa65.keygen();
}
