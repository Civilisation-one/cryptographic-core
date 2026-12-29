import type { HandshakeState } from "./contracts.js";

export class HandshakeStateMachine {
  #state: HandshakeState = "NEW";

  get state(): HandshakeState {
    return this.#state;
  }

  transition(next: HandshakeState): HandshakeState {
    if (this.#state === "FAILED") {
      throw new Error("FAILED is terminal");
    }
    const allowed: Readonly<Record<HandshakeState, readonly HandshakeState[]>> = {
      NEW: ["HELLO_SENT", "HELLO_RECEIVED", "FAILED"],
      HELLO_SENT: ["PEER_AUTHENTICATED", "FAILED"],
      HELLO_RECEIVED: ["PEER_AUTHENTICATED", "FAILED"],
      PEER_AUTHENTICATED: ["KEY_DERIVED", "FAILED"],
      KEY_DERIVED: ["FINISHED_VERIFIED", "FAILED"],
      FINISHED_VERIFIED: ["ESTABLISHED", "FAILED"],
      ESTABLISHED: ["FAILED"],
      FAILED: [],
    };
    if (!allowed[this.#state].includes(next)) {
      throw new Error(`Invalid handshake transition: ${this.#state} -> ${next}`);
    }
    this.#state = next;
    return this.#state;
  }

  fail(): HandshakeState {
    if (this.#state !== "FAILED") this.#state = "FAILED";
    return this.#state;
  }

  assertApplicationDataAllowed(): void {
    if (this.#state !== "ESTABLISHED") {
      throw new Error("Application data is forbidden before ESTABLISHED");
    }
  }
}
