import test from "node:test";
import assert from "node:assert/strict";
import type {
  HandshakeState,
  HandshakeFailure,
  Crypto002SuiteId,
} from "../src/crypto002/contracts.js";

test("C1-CRYPTO-002 suite identifier is explicitly versioned", () => {
  const suite: Crypto002SuiteId = "C1-PQ-1";
  assert.equal(suite, "C1-PQ-1");
});

test("handshake state vocabulary has terminal failure and established states", () => {
  const established: HandshakeState = "ESTABLISHED";
  const failed: HandshakeState = "FAILED";
  assert.notEqual(established, failed);
});

test("failure diagnostics use bounded non-secret error codes", () => {
  const failure: HandshakeFailure = {
    code: "IDENTITY_REJECTED",
    message: "Peer identity did not satisfy trust policy",
  };
  assert.equal(failure.code, "IDENTITY_REJECTED");
  assert.equal(/private key|shared secret|ciphertext/i.test(failure.message), false);
});
