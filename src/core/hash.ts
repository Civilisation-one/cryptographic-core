import { createHash } from "node:crypto";

export const HASH_ALGORITHM = "sha3-256" as const;

export function sha3_256(data: Uint8Array): Buffer {
  return createHash(HASH_ALGORITHM).update(data).digest();
}

export function domainHash(domain: string, data: Uint8Array): Buffer {
  if (!domain || domain.includes("\u0000")) throw new TypeError("Invalid hash domain");
  return sha3_256(Buffer.concat([Buffer.from(domain, "utf8"), Buffer.from([0]), Buffer.from(data)]));
}
