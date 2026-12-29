/**
 * C1-CRYPTO-002 provider contracts.
 *
 * Interfaces only: these types do not implement or claim cryptographic security.
 * Production adapters must use reviewed implementations and official test vectors.
 */

export type Crypto002SuiteId = "C1-PQ-1";

export interface PublicIdentity {
  readonly subject: string;
  readonly keyId: string;
  readonly role: "client" | "server" | "service";
  readonly issuer: string;
  readonly notBefore: number;
  readonly notAfter: number;
  readonly policyVersion: string;
  readonly publicKey: Uint8Array;
  readonly algorithm: "ML-DSA-65";
  readonly signature: Uint8Array;
}

export interface IdentityVerificationContext {
  readonly trustedIssuers: readonly string[];
  readonly nowUnixSeconds: number;
  readonly requiredRole: PublicIdentity["role"];
  readonly requiredPolicyVersion: string;
}

export interface IdentityVerifier {
  verifyIdentity(
    identity: PublicIdentity,
    context: IdentityVerificationContext,
  ): Promise<boolean>;
  verifyTranscriptSignature(
    identity: PublicIdentity,
    transcriptHash: Uint8Array,
    signature: Uint8Array,
  ): Promise<boolean>;
}

export interface MlKem768Provider {
  generateKeyPair(): Promise<{
    readonly publicKey: Uint8Array;
    readonly privateKey: Uint8Array;
  }>;
  encapsulate(publicKey: Uint8Array): Promise<{
    readonly ciphertext: Uint8Array;
    readonly sharedSecret: Uint8Array;
  }>;
  decapsulate(
    ciphertext: Uint8Array,
    privateKey: Uint8Array,
  ): Promise<Uint8Array>;
}

export interface MlDsa65Provider {
  sign(privateKey: Uint8Array, message: Uint8Array): Promise<Uint8Array>;
  verify(
    publicKey: Uint8Array,
    message: Uint8Array,
    signature: Uint8Array,
  ): Promise<boolean>;
}

export interface TranscriptHashProvider {
  sha3_256(input: Uint8Array): Promise<Uint8Array>;
}

export interface KeyScheduleProvider {
  derive(
    inputKeyMaterial: Uint8Array,
    salt: Uint8Array,
    context: Uint8Array,
  ): Promise<{
    readonly clientToServerKey: Uint8Array;
    readonly serverToClientKey: Uint8Array;
    readonly clientFinishedKey: Uint8Array;
    readonly serverFinishedKey: Uint8Array;
  }>;
}

export type HandshakeState =
  | "NEW"
  | "HELLO_SENT"
  | "HELLO_RECEIVED"
  | "PEER_AUTHENTICATED"
  | "KEY_DERIVED"
  | "FINISHED_VERIFIED"
  | "ESTABLISHED"
  | "FAILED";

export interface HandshakeSessionView {
  readonly sessionId: string;
  readonly state: HandshakeState;
  readonly suite: Crypto002SuiteId;
  readonly transcriptHash?: Uint8Array;
}

export interface ReplayGuard {
  /**
   * Atomically records (peerKeyId, sessionId, nonce) for the configured
   * retention window. Returns false for a duplicate. Implementations must
   * define distributed consistency and expiry semantics.
   */
  acceptFreshHandshake(input: {
    readonly peerKeyId: string;
    readonly sessionId: string;
    readonly nonce: Uint8Array;
  }): Promise<boolean>;
}

export interface HandshakeFailure {
  readonly code:
    | "UNSUPPORTED_VERSION"
    | "UNSUPPORTED_SUITE"
    | "INVALID_MESSAGE"
    | "IDENTITY_REJECTED"
    | "SIGNATURE_REJECTED"
    | "REPLAY_REJECTED"
    | "TRANSCRIPT_MISMATCH"
    | "KEY_CONFIRMATION_FAILED"
    | "INVALID_STATE"
    | "TIMEOUT";
  /** Safe for diagnostics; MUST NOT contain keys, secrets or raw private data. */
  readonly message: string;
}
