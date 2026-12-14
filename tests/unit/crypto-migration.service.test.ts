import { describe, expect, test } from "bun:test";
import {
  CryptoMigrationService,
  InvalidCryptoMigrationError,
  type CryptoMigrationState,
  type CryptoMigrationStore,
} from "../../src/security/crypto/migration/crypto-migration.service";

describe("Crypto migration strategy", () => {
  test("allows only classical to hybrid migration initially", async () => {
    let stored: CryptoMigrationState | null = null;
    const store: CryptoMigrationStore = {
      async get() {
        return stored;
      },
      async set(state) {
        stored = state;
        return state;
      },
    };
    const migration = new CryptoMigrationService(store);

    const plan = await migration.plan("classical-only", "hybrid");
    expect(plan.status).toBe("planned");

    await expect(
      migration.plan("classical-only", "pqc-only"),
    ).rejects.toBeInstanceOf(InvalidCryptoMigrationError);
  });

  test("starts and completes a hybrid migration", async () => {
    let stored: CryptoMigrationState = {
      currentMode: "classical-only",
      targetMode: "hybrid",
      status: "planned",
      currentKeyId: null,
      targetKeyId: null,
      reason: null,
    };
    const migration = new CryptoMigrationService({
      async get() {
        return stored;
      },
      async set(state) {
        stored = state;
        return state;
      },
    });

    const started = await migration.start(stored, "hybrid-v2");
    expect(started.status).toBe("in_progress");
    expect(started.targetKeyId).toBe("hybrid-v2");

    const completed = await migration.complete(started);
    expect(completed.status).toBe("completed");
    expect(completed.currentMode).toBe("hybrid");
  });

  test("blocks PQC-only migration until interoperability exists", async () => {
    let stored: CryptoMigrationState = {
      currentMode: "hybrid",
      targetMode: "pqc-only",
      status: "planned",
      currentKeyId: null,
      targetKeyId: null,
      reason: null,
    };
    const migration = new CryptoMigrationService({
      async get() {
        return stored;
      },
      async set(state) {
        stored = state;
        return state;
      },
    });

    await expect(
      migration.start(stored, "pqc-v3"),
    ).rejects.toThrow("PQC-only migration is blocked");
  });
});
