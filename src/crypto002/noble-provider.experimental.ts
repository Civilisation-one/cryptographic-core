/**
 * EXPERIMENTAL ONLY — NOT APPROVED FOR PRODUCTION.
 *
 * Adapter for @noble/post-quantum. The upstream project documents that its
 * JavaScript implementation is not constant-time and has not had an
 * independent security audit. Use only in isolated test/benchmark contexts
 * until a reviewed native/constant-time provider is selected.
 */
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import type { MlKem768Provider, MlDsa65Provider } from "./contracts.js";

const KEM_PUBLIC_KEY_BYTES = 1184;
const KEM_SECRET_KEY_BYTES = 2400;
const KEM_CIPHERTEXT_BYTES = 1088;
const SHARED_SECRET_BYTES = 32;

const DSA_PUBLIC_KEY_BYTES = 1952;
const DSA_SECRET_KEY_BYTES = 4032;
const DSA_SIGNATURE_BYTES = 3309;

function requireLength(value: Uint8Array, expected: number, label: string): void {
  if (!(value instanceof Uint8Array) || value.length !== expected) {
    throw new TypeError(`${label} must be exactly ${expected} bytes`);
  }
}

/** ML-KEM-768 adapter. All methods wrap the synchronous upstream API. */
export class ExperimentalNobleMlKem768 implements MlKem768Provider {
  async generateKeyPair(): Promise<{ publicKey: Uint8Array; privateKey: Uint8Array }> {
    const keys = ml_kem768.keygen();
    requireLength(keys.publicKey, KEM_PUBLIC_KEY_BYTES, "ML-KEM-768 public key");
    requireLength(keys.secretKey, KEM_SECRET_KEY_BYTES, "ML-KEM-768 secret key");
    return {
      publicKey: Uint8Array.from(keys.publicKey),
      privateKey: Uint8Array.from(keys.secretKey),
    };
  }

  async encapsulate(publicKey: Uint8Array): Promise<{
    ciphertext: Uint8Array;
    sharedSecret: Uint8Array;
  }> {
    requireLength(publicKey, KEM_PUBLIC_KEY_BYTES, "ML-KEM-768 public key");
    const result = ml_kem768.encapsulate(publicKey);
    requireLength(result.cipherText, KEM_CIPHERTEXT_BYTES, "ML-KEM-768 ciphertext");
    requireLength(result.sharedSecret, SHARED_SECRET_BYTES, "ML-KEM-768 shared secret");
    return {
      ciphertext: Uint8Array.from(result.cipherText),
      sharedSecret: Uint8Array.from(result.sharedSecret),
    };
  }

  async decapsulate(ciphertext: Uint8Array, privateKey: Uint8Array): Promise<Uint8Array> {
    requireLength(ciphertext, KEM_CIPHERTEXT_BYTES, "ML-KEM-768 ciphertext");
    requireLength(privateKey, KEM_SECRET_KEY_BYTES, "ML-KEM-768 secret key");
    const secret = ml_kem768.decapsulate(ciphertext, privateKey);
    requireLength(secret, SHARED_SECRET_BYTES, "ML-KEM-768 shared secret");
    return Uint8Array.from(secret);
  }
}

/** ML-DSA-65 adapter. Signatures use the library's randomized default. */
export class ExperimentalNobleMlDsa65 implements MlDsa65Provider {
  async sign(privateKey: Uint8Array, message: Uint8Array): Promise<Uint8Array> {
    requireLength(privateKey, DSA_SECRET_KEY_BYTES, "ML-DSA-65 secret key");
    if (!(message instanceof Uint8Array)) throw new TypeError("message must be Uint8Array");
    const signature = ml_dsa65.sign(message, privateKey);
    requireLength(signature, DSA_SIGNATURE_BYTES, "ML-DSA-65 signature");
    return Uint8Array.from(signature);
  }

  async verify(
    publicKey: Uint8Array,
    message: Uint8Array,
    signature: Uint8Array,
  ): Promise<boolean> {
    requireLength(publicKey, DSA_PUBLIC_KEY_BYTES, "ML-DSA-65 public key");
    requireLength(signature, DSA_SIGNATURE_BYTES, "ML-DSA-65 signature");
    if (!(message instanceof Uint8Array)) throw new TypeError("message must be Uint8Array");
    try {
      return ml_dsa65.verify(signature, message, publicKey);
    } catch {
      return false;
    }
  }
}

export const experimentalPqcProfile = Object.freeze({
  suite: "C1-PQ-1",
  provider: "@noble/post-quantum",
  version: "0.8.1",
  productionApproved: false,
  constantTimeClaim: false,
  independentAuditConfirmed: false,
});
