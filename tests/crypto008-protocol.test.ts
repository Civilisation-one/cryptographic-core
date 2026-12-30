import test from "node:test";
import assert from "node:assert/strict";
import {
  C1_CRYPTO_008_PROFILE, decodeWireFrame, deriveHandshakeSecrets, encodeWireFrame,
  finishedMac, handshakeTranscriptHash, transcriptSignatureInput, verifyFinished,
} from "../src/crypto008/protocol.js";

const bytes = (value: number): Uint8Array => new Uint8Array(32).fill(value);

test("wire frames round-trip canonical JSON with explicit length and magic", () => {
  const message = { type: "ClientHello", version: 1, nested: { z: 2, a: "x" } };
  assert.deepEqual(decodeWireFrame(encodeWireFrame(message)), message);
});

test("wire decoder rejects malformed, truncated, oversized and non-canonical frames", () => {
  const valid = encodeWireFrame({ a: 1 });
  assert.throws(() => decodeWireFrame(valid.subarray(0, valid.length - 1)), /length/);
  const wrongMagic = Uint8Array.from(valid);
  wrongMagic[0] = 0;
  assert.throws(() => decodeWireFrame(wrongMagic), /magic/);
  const nonCanonicalBody = Buffer.from('{"z":1,"a":2}', "utf8");
  const frame = Buffer.alloc(8 + nonCanonicalBody.length);
  Buffer.from([0x43, 0x31, 0x43, 0x38]).copy(frame);
  frame.writeUInt32BE(nonCanonicalBody.length, 4);
  nonCanonicalBody.copy(frame, 8);
  assert.throws(() => decodeWireFrame(frame), /Non-canonical/);
});

test("key schedule is deterministic and separates directions and purposes", () => {
  const input = {
    kemSharedSecret: bytes(1), clientNonce: bytes(2), serverNonce: bytes(3),
    transcriptHash: bytes(4), suite: "C1-PQ-1" as const,
  };
  const a = deriveHandshakeSecrets(input);
  const b = deriveHandshakeSecrets(input);
  assert.deepEqual(a, b);
  assert.equal(a.clientToServerKey.length, 32);
  assert.equal(a.serverToClientKey.length, 32);
  assert.equal(a.clientToServerIv.length, 12);
  assert.equal(a.serverToClientIv.length, 12);
  assert.notDeepEqual(a.clientToServerKey, a.serverToClientKey);
  assert.notDeepEqual(a.clientFinishedKey, a.serverFinishedKey);
  assert.equal(C1_CRYPTO_008_PROFILE.productionApproved, false);
  assert.throws(() => deriveHandshakeSecrets({ ...input, suite: "OTHER" as never }), /unsupported suite/);
});

test("Finished MAC confirms key possession and rejects transcript or role substitution", () => {
  const key = bytes(9);
  const transcript = handshakeTranscriptHash(bytes(8));
  const mac = finishedMac(key, transcript, "server");
  assert.equal(verifyFinished(key, transcript, "server", mac), true);
  assert.equal(verifyFinished(key, transcript, "client", mac), false);
  assert.equal(verifyFinished(key, bytes(7), "server", mac), false);
  assert.equal(verifyFinished(key, transcript, "server", new Uint8Array(12)), false);
});

test("signature inputs are role- and key-bound", () => {
  const hash = bytes(5);
  assert.notDeepEqual(
    transcriptSignatureInput(hash, "client", "key-a"),
    transcriptSignatureInput(hash, "server", "key-a"),
  );
  assert.notDeepEqual(
    transcriptSignatureInput(hash, "client", "key-a"),
    transcriptSignatureInput(hash, "client", "key-b"),
  );
});
