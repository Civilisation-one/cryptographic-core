import { canonicalBytes } from "../core/canonical.js";
import { domainHash } from "../core/hash.js";
import type { AuditAppendStore, AuditEvent } from "./contracts.js";

const GENESIS = "0".repeat(64);
const hashEvent = (event: Omit<AuditEvent, "eventHash">): string =>
  Buffer.from(domainHash("C1-CRYPTO-007/AUDIT/v1", canonicalBytes(event))).toString("hex");

export class InMemoryAuditStore implements AuditAppendStore {
  readonly #events: AuditEvent[] = [];

  async append(expectedSequence: number, event: AuditEvent): Promise<void> {
    if (expectedSequence !== this.#events.length + 1 || event.sequence !== expectedSequence) {
      throw new Error("AUDIT_SEQUENCE_CONFLICT");
    }
    this.#events.push({ ...event });
  }

  async readAll(): Promise<readonly AuditEvent[]> {
    return this.#events.map((event) => ({ ...event }));
  }
}

export class AuditLedger {
  constructor(
    private readonly store: AuditAppendStore,
    private readonly now: () => number = () => Math.floor(Date.now() / 1000),
  ) {}

  async append(input: {
    actorId: string; action: string; targetId: string; authorizationId: string;
    outcome: AuditEvent["outcome"]; metadataDigest: string;
  }): Promise<AuditEvent> {
    if (!input.actorId || !input.action || !input.targetId || !input.authorizationId || !input.metadataDigest) {
      throw new TypeError("Audit event fields must be non-empty");
    }
    const events = await this.store.readAll();
    const previous = events.at(-1);
    const body = {
      sequence: events.length + 1, timestamp: this.now(), actorId: input.actorId,
      action: input.action, targetId: input.targetId, authorizationId: input.authorizationId,
      outcome: input.outcome, metadataDigest: input.metadataDigest,
      previousHash: previous?.eventHash ?? GENESIS,
    };
    if (!Number.isSafeInteger(body.timestamp)) throw new TypeError("Invalid audit timestamp");
    const event: AuditEvent = { ...body, eventHash: hashEvent(body) };
    await this.store.append(event.sequence, event);
    return { ...event };
  }

  async verify(): Promise<{ valid: boolean; checked: number; failureIndex?: number; reason?: string }> {
    const events = await this.store.readAll();
    let previousHash = GENESIS;
    for (let i = 0; i < events.length; i++) {
      const event = events[i];
      if (!event) return { valid: false, checked: i, failureIndex: i, reason: "MISSING_EVENT" };
      const { eventHash, ...body } = event;
      if (event.sequence !== i + 1) return { valid: false, checked: i, failureIndex: i, reason: "SEQUENCE" };
      if (event.previousHash !== previousHash) return { valid: false, checked: i, failureIndex: i, reason: "LINK" };
      if (hashEvent(body) !== eventHash) return { valid: false, checked: i, failureIndex: i, reason: "HASH" };
      previousHash = eventHash;
    }
    return { valid: true, checked: events.length };
  }
}
