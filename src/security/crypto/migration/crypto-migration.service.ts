export type CryptoMigrationMode =
  | "classical-only"
  | "hybrid"
  | "pqc-only";

export type CryptoMigrationStatus =
  | "planned"
  | "in_progress"
  | "completed"
  | "blocked";

export type CryptoMigrationState = {
  currentMode: CryptoMigrationMode;
  targetMode: CryptoMigrationMode;
  status: CryptoMigrationStatus;
  currentKeyId: string | null;
  targetKeyId: string | null;
  reason: string | null;
};

export interface CryptoMigrationStore {
  get(): Promise<CryptoMigrationState | null>;
  set(state: CryptoMigrationState): Promise<CryptoMigrationState>;
}

export class InvalidCryptoMigrationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "InvalidCryptoMigrationError";
  }
}

export class CryptoMigrationService {
  constructor(private readonly store: CryptoMigrationStore) {}

  async getPlan(): Promise<CryptoMigrationState | null> {
    return this.store.get();
  }

  async plan(
    currentMode: CryptoMigrationMode,
    targetMode: CryptoMigrationMode,
  ): Promise<CryptoMigrationState> {
    const allowed =
      (currentMode === "classical-only" && targetMode === "hybrid") ||
      (currentMode === "hybrid" && targetMode === "pqc-only");

    if (!allowed) {
      throw new InvalidCryptoMigrationError(
        "Migration must follow classical-only -> hybrid -> pqc-only",
      );
    }

    const reason =
      targetMode === "hybrid"
        ? "Hybrid signatures require classical and ML-DSA interoperability."
        : "PQC-only requires an interoperable PQC JOSE/JWT provider.";

    return this.store.set({
      currentMode,
      targetMode,
      status: "planned",
      currentKeyId: null,
      targetKeyId: null,
      reason,
    });
  }

  async start(
    currentState: CryptoMigrationState,
    targetKeyId: string,
  ): Promise<CryptoMigrationState> {
    if (currentState.status !== "planned") {
      throw new InvalidCryptoMigrationError(
        "Only a planned migration can be started",
      );
    }
    if (!targetKeyId) {
      throw new InvalidCryptoMigrationError(
        "A target key ID is required",
      );
    }
    if (currentState.targetMode === "pqc-only") {
      throw new InvalidCryptoMigrationError(
        "PQC-only migration is blocked until an interoperable provider exists",
      );
    }

    return this.store.set({
      ...currentState,
      status: "in_progress",
      targetKeyId,
      reason: "Hybrid migration is active.",
    });
  }

  async complete(
    currentState: CryptoMigrationState,
  ): Promise<CryptoMigrationState> {
    if (currentState.status !== "in_progress") {
      throw new InvalidCryptoMigrationError(
        "Only an in-progress migration can be completed",
      );
    }

    return this.store.set({
      ...currentState,
      currentMode: currentState.targetMode,
      status: "completed",
      currentKeyId: currentState.targetKeyId,
      reason: "Migration completed.",
    });
  }

  block(
    currentState: CryptoMigrationState,
    reason: string,
  ): Promise<CryptoMigrationState> {
    return this.store.set({
      ...currentState,
      status: "blocked",
      reason,
    });
  }
}
