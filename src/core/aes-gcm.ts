import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { domainHash } from "./hash.js";

export interface AesGcmEnvelope {
  algorithm: "AES-256-GCM";
  nonce: string;
  ciphertext: string;
  tag: string;
  aadHash: string;
}

const KEY_BYTES = 32;
const NONCE_BYTES = 12;
const TAG_BYTES = 16;

export function encryptAes256Gcm(
  key: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array = new Uint8Array()
): AesGcmEnvelope {
  if (key.byteLength !== KEY_BYTES) throw new TypeError("AES-256-GCM requires a 32-byte key");
  const nonce = randomBytes(NONCE_BYTES);
  const cipher = createCipheriv("aes-256-gcm", Buffer.from(key), nonce, { authTagLength: TAG_BYTES });
  cipher.setAAD(Buffer.from(aad));
  const ciphertext = Buffer.concat([cipher.update(Buffer.from(plaintext)), cipher.final()]);
  return {
    algorithm: "AES-256-GCM",
    nonce: nonce.toString("base64"),
    ciphertext: ciphertext.toString("base64"),
    tag: cipher.getAuthTag().toString("base64"),
    aadHash: domainHash("C1-CRYPTO-001/AAD/v1", aad).toString("hex")
  };
}

export function decryptAes256Gcm(
  key: Uint8Array,
  envelope: AesGcmEnvelope,
  aad: Uint8Array = new Uint8Array()
): Buffer {
  if (key.byteLength !== KEY_BYTES) throw new TypeError("AES-256-GCM requires a 32-byte key");
  if (envelope.algorithm !== "AES-256-GCM") throw new TypeError("Unsupported encryption algorithm");
  if (domainHash("C1-CRYPTO-001/AAD/v1", aad).toString("hex") !== envelope.aadHash) {
    throw new Error("AAD_MISMATCH");
  }
  const nonce = Buffer.from(envelope.nonce, "base64");
  const tag = Buffer.from(envelope.tag, "base64");
  if (nonce.byteLength !== NONCE_BYTES || tag.byteLength !== TAG_BYTES) throw new TypeError("Malformed AES-GCM envelope");
  const decipher = createDecipheriv("aes-256-gcm", Buffer.from(key), nonce, { authTagLength: TAG_BYTES });
  decipher.setAAD(Buffer.from(aad));
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(Buffer.from(envelope.ciphertext, "base64")), decipher.final()]);
}
