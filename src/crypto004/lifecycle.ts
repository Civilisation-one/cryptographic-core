import type { IdentityLifecycleState } from "./contracts.js";

const transitions: Readonly<Record<IdentityLifecycleState, readonly IdentityLifecycleState[]>> = {
  PENDING: ["ACTIVE", "REVOKED"],
  ACTIVE: ["SUSPENDED", "RETIRING", "REVOKED", "COMPROMISED"],
  SUSPENDED: ["ACTIVE", "REVOKED", "COMPROMISED"],
  RETIRING: ["REVOKED", "COMPROMISED"],
  REVOKED: [],
  COMPROMISED: [],
};

export class IdentityLifecycle {
  #state: IdentityLifecycleState = "PENDING";
  get state(): IdentityLifecycleState { return this.#state; }

  transition(next: IdentityLifecycleState): IdentityLifecycleState {
    if (!transitions[this.#state].includes(next)) {
      throw new Error(`Invalid identity lifecycle transition: ${this.#state} -> ${next}`);
    }
    this.#state = next;
    return this.#state;
  }

  assertUsable(): void {
    if (this.#state !== "ACTIVE") throw new Error("Identity is not active");
  }
}
