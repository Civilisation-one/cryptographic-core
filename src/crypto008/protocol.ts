import { createHash, createHmac, hkdfSync, timingSafeEqual } from "node:crypto";
import { canonicalBytes, canonicalJson } from "../core/canonical.js";
import type { Crypto002SuiteId } from "../crypto002/contracts.js";

export const C1_CRYPTO_008_PROFILE = Object.freeze({
  protocolId: "C1-CRYPTO-008",
  version: 1,
  suite: "C1-PQ-1" as Crypto002SuiteId,
  hash: "SHA3-256",
  kdf: "HKDF-SHA-384",
  signature: "ML-DSA-65",
  kem: "ML-KEM-768",
  trafficAead: "AES-256-GCM",
  productionApproved: false,
});

const MAGIC = Buffer.from([0x43, 0x31, 0x43, 0x38]); // "C1C8"
const MAX_FRAME_BYTES = 65_536;
const encoder = new TextEncoder();

export function encodeWireFrame(message: unknown): Uint8Array {
  const body = canonicalBytes(message);
  if (body.length === 0 || body.length > MAX_FRAME_BYTES) {
    throw new RangeError("Wire message exceeds the permitted frame size");
  }
  const frame = Buffer.allocUnsafe(8 + body.length);
  MAGIC.copy(frame, 0);
  frame.writeUInt32BE(body.length, 4);
  Buffer.from(body).copy(frame, 8);
  return frame;
}

export function decodeWireFrame(frame: Uint8Array): unknown {
  if (!(frame instanceof Uint8Array) || frame.length < 9 || frame.length > MAX_FRAME_BYTES + 8) {
    throw new TypeError("Invalid wire frame length");
  }
  const bytes = Buffer.from(frame);
  if (!bytes.subarray(0, 4).equals(MAGIC)) throw new TypeError("Invalid wire frame magic");
  const length = bytes.readUInt32BE(4);
  if (length === 0 || length > MAX_FRAME_BYTES || length !== bytes.length - 8) {
    throw new TypeError("Invalid wire frame payload length");
  }
  const json = bytes.subarray(8).toString("utf8");
  const value: unknown = JSON.parse(json);
  if (canonicalJson(value) !== json) throw new TypeError("Non-canonical wire payload");
  return value;
}

export function sha3_256(input: Uint8Array): Uint8Array {
  return createHash("sha3-256").update(input).digest();
}

export function handshakeTranscriptHash(transcript: Uint8Array): Uint8Array {
  return sha3_256(Buffer.concat([encoder.encode("C1-CRYPTO-008/TRANSCRIPT-HASH/v1\0"), transcript]));
}

export interface HandshakeSecrets {
  readonly clientToServerKey: Uint8Array;
  readonly serverToClientKey: Uint8Array;
  readonly clientToServerIv: Uint8Array;
  readonly serverToClientIv: Uint8Array;
  readonly clientFinishedKey: Uint8Array;
  readonly serverFinishedKey: Uint8Array;
}

function expand(prk: Uint8Array, label: string, context: Uint8Array, length: number): Uint8Array {
  const info = Buffer.concat([
    encoder.encode("C1-CRYPTO-008/"),
    encoder.encode(label),
    Buffer.from([0]),
    context,
  ]);
  return Buffer.from(hkdfSync("sha384", prk, Buffer.alloc(0), info, length));
}

/** HKDF-SHA-384 key schedule. Output lengths are fixed by protocol version 1. */
export function deriveHandshakeSecrets(input: {
  readonly kemSharedSecret: Uint8Array;
  readonly clientNonce: Uint8Array;
  readonly serverNonce: Uint8Array;
  readonly transcriptHash: Uint8Array;
  readonly suite: Crypto002SuiteId;
}): HandshakeSecrets {
  if (input.kemSharedSecret.length !== 32 || input.clientNonce.length !== 32 ||
      input.serverNonce.length !== 32 || input.transcriptHash.length !== 32 ||
      input.suite !== C1_CRYPTO_008_PROFILE.suite) {
    throw new TypeError("Invalid key schedule input or unsupported suite");
  }
  const salt = sha3_256(Buffer.concat([
    encoder.encode("C1-CRYPTO-008/SALT/v1\0"),
    input.clientNonce, input.serverNonce, input.transcriptHash,
  ]));
  const prk = Buffer.from(hkdfSync("sha384", input.kemSharedSecret, salt, encoder.encode("C1-CRYPTO-008/EXTRACT/v1"), 48));
  const context = canonicalBytes({
    protocolId: C1_CRYPTO_008_PROFILE.protocolId,
    version: C1_CRYPTO_008_PROFILE.version,
    suite: input.suite,
    transcriptHash: Buffer.from(input.transcriptHash).toString("hex"),
  });
  return Object.freeze({
    clientToServerKey: expand(prk, "CLIENT-TRAFFIC-KEY", context, 32),
    serverToClientKey: expand(prk, "SERVER-TRAFFIC-KEY", context, 32),
    clientToServerIv: expand(prk, "CLIENT-TRAFFIC-IV", context, 12),
    serverToClientIv: expand(prk, "SERVER-TRAFFIC-IV", context, 12),
    clientFinishedKey: expand(prk, "CLIENT-FINISHED", context, 32),
    serverFinishedKey: expand(prk, "SERVER-FINISHED", context, 32),
  });
}

export type FinishedRole = "client" | "server";

export function finishedMac(
  key: Uint8Array,
  transcriptHash: Uint8Array,
  sender: FinishedRole,
): Uint8Array {
  if (key.length !== 32 || transcriptHash.length !== 32) throw new TypeError("Invalid Finished input length");
  return createHmac("sha384", key)
    .update(encoder.encode(`C1-CRYPTO-008/FINISHED/${sender}/v1\0`))
    .update(transcriptHash)
    .digest();
}

export function verifyFinished(
  key: Uint8Array,
  transcriptHash: Uint8Array,
  sender: FinishedRole,
  received: Uint8Array,
): boolean {
  if (!(received instanceof Uint8Array) || received.length !== 48) return false;
  const expected = finishedMac(key, transcriptHash, sender);
  return timingSafeEqual(Buffer.from(expected), Buffer.from(received));
}

/** Domain-separated input to ML-DSA-65 for each peer's transcript authentication. */
export function transcriptSignatureInput(
  transcriptHash: Uint8Array,
  sender: FinishedRole,
  senderKeyId: string,
): Uint8Array {
  if (transcriptHash.length !== 32 || !senderKeyId.trim()) throw new TypeError("Invalid signature context");
  return Buffer.concat([
    encoder.encode(`C1-CRYPTO-008/AUTH/${sender}/v1\0`),
    transcriptHash,
    Buffer.from([0]),
    encoder.encode(senderKeyId),
  ]);
}
