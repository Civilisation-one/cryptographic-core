import { canonicalBytes } from "../core/canonical.js";
import type { Crypto002SuiteId } from "./contracts.js";

export interface ClientHelloV1 {
  readonly type: "ClientHello";
  readonly protocolId: "C1-CRYPTO-002";
  readonly version: 1;
  readonly suiteOffers: readonly Crypto002SuiteId[];
  readonly clientNonce: string;
  readonly sessionId: string;
  readonly clientKemPublicKey: string;
  readonly clientKeyId: string;
  readonly requestedService: string;
  readonly role: "client";
}

export interface ServerHelloV1 {
  readonly type: "ServerHello";
  readonly protocolId: "C1-CRYPTO-002";
  readonly version: 1;
  readonly selectedSuite: Crypto002SuiteId;
  readonly serverNonce: string;
  readonly kemCiphertext: string;
  readonly serverKeyId: string;
  readonly role: "server";
  readonly signature: string;
}

export interface ClientAuthV1 {
  readonly type: "ClientAuth";
  readonly clientKeyId: string;
  readonly signature: string;
}

export type HandshakeTranscriptMessage =
  | ClientHelloV1
  | Omit<ServerHelloV1, "signature">;

const DOMAIN = "C1-CRYPTO-002/TRANSCRIPT/v1\0";

function requireNonEmpty(value: string, label: string): void {
  if (typeof value !== "string" || value.length === 0) {
    throw new TypeError(`${label} must be a non-empty string`);
  }
}

/**
 * Produces bytes for the transcript hash. This uses the repository's current
 * deterministic JSON subset; it is NOT RFC 8785 JCS and must not be described
 * as JCS. A standardized encoding migration requires a protocol-version change.
 */
export function encodeHandshakeTranscript(
  clientHello: ClientHelloV1,
  serverHello: Omit<ServerHelloV1, "signature">,
): Uint8Array {
  requireNonEmpty(clientHello.sessionId, "sessionId");
  requireNonEmpty(clientHello.clientNonce, "clientNonce");
  requireNonEmpty(serverHello.serverNonce, "serverNonce");
  requireNonEmpty(clientHello.clientKeyId, "clientKeyId");
  requireNonEmpty(serverHello.serverKeyId, "serverKeyId");
  requireNonEmpty(clientHello.requestedService, "requestedService");
  requireNonEmpty(clientHello.clientKemPublicKey, "clientKemPublicKey");
  requireNonEmpty(serverHello.kemCiphertext, "kemCiphertext");

  if (clientHello.protocolId !== serverHello.protocolId ||
      clientHello.version !== serverHello.version ||
      clientHello.protocolId !== "C1-CRYPTO-002" ||
      clientHello.version !== 1) {
    throw new TypeError("Handshake protocol/version mismatch");
  }
  if (!clientHello.suiteOffers.includes(serverHello.selectedSuite)) {
    throw new TypeError("Selected suite was not offered by client");
  }
  if (clientHello.role !== "client" || serverHello.role !== "server") {
    throw new TypeError("Invalid handshake role binding");
  }
  if (new Set(clientHello.suiteOffers).size !== clientHello.suiteOffers.length) {
    throw new TypeError("Duplicate suite offers are not permitted");
  }

  return Buffer.concat([
    Buffer.from(DOMAIN, "utf8"),
    canonicalBytes(clientHello),
    Buffer.from([0]),
    canonicalBytes(serverHello),
  ]);
}
