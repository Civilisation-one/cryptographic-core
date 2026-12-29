import test from "node:test";
import assert from "node:assert/strict";
import { encodeHandshakeTranscript, type ClientHelloV1, type ServerHelloV1 } from "../src/crypto002/transcript.js";
import { HandshakeStateMachine } from "../src/crypto002/handshake-state.js";

const clientHello: ClientHelloV1 = {
  type: "ClientHello",
  protocolId: "C1-CRYPTO-002",
  version: 1,
  suiteOffers: ["C1-PQ-1"],
  clientNonce: "client-nonce-unique",
  sessionId: "session-0001",
  clientKemPublicKey: "test-encoded-kem-public-key",
  clientKeyId: "client-key-id",
  requestedService: "civ1-node",
  role: "client",
};

const serverHello: Omit<ServerHelloV1, "signature"> = {
  type: "ServerHello",
  protocolId: "C1-CRYPTO-002",
  version: 1,
  selectedSuite: "C1-PQ-1",
  serverNonce: "server-nonce-unique",
  kemCiphertext: "test-encoded-kem-ciphertext",
  serverKeyId: "server-key-id",
  role: "server",
};

test("transcript encoding is deterministic for the same messages", () => {
  assert.deepEqual(
    encodeHandshakeTranscript(clientHello, serverHello),
    encodeHandshakeTranscript(clientHello, serverHello),
  );
});

test("transcript changes when a bound field changes", () => {
  const changed = { ...serverHello, serverKeyId: "other-server-key" };
  assert.notDeepEqual(
    encodeHandshakeTranscript(clientHello, serverHello),
    encodeHandshakeTranscript(clientHello, changed),
  );
});

test("unoffered suite is rejected before transcript hashing", () => {
  const noSuitesOffered = { ...clientHello, suiteOffers: [] };
  assert.throws(() => encodeHandshakeTranscript(noSuitesOffered, serverHello), /not offered/);
});

test("protocol downgrade and role substitution are rejected", () => {
  const downgraded = { ...serverHello, version: 0 } as unknown as typeof serverHello;
  const wrongRole = { ...serverHello, role: "client" } as unknown as typeof serverHello;
  assert.throws(
    () => encodeHandshakeTranscript(clientHello, downgraded),
    /protocol\/version mismatch/,
  );
  assert.throws(
    () => encodeHandshakeTranscript(clientHello, wrongRole),
    /role binding/,
  );
});

test("state machine rejects application data before establishment", () => {
  const machine = new HandshakeStateMachine();
  assert.throws(() => machine.assertApplicationDataAllowed(), /forbidden/);
});

test("state machine permits only monotonic successful transitions", () => {
  const machine = new HandshakeStateMachine();
  machine.transition("HELLO_SENT");
  machine.transition("PEER_AUTHENTICATED");
  machine.transition("KEY_DERIVED");
  machine.transition("FINISHED_VERIFIED");
  machine.transition("ESTABLISHED");
  assert.equal(machine.state, "ESTABLISHED");
  machine.assertApplicationDataAllowed();
  assert.throws(() => machine.transition("KEY_DERIVED"), /Invalid handshake transition/);
});

test("FAILED is terminal and cannot reach ESTABLISHED", () => {
  const machine = new HandshakeStateMachine();
  machine.fail();
  assert.equal(machine.state, "FAILED");
  assert.throws(() => machine.transition("ESTABLISHED"), /terminal/);
});
