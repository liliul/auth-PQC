import { describe, expect, test } from "bun:test";
import { KeyRegistrationService } from "../../src/security/crypto/key-management/key-registration.service";
import type {
  CryptoKeyRecordRepository,
  CryptoKeyRecord,
} from "../../src/security/crypto/key-management/key-record.repository";

interface KeyRecordStore {
  register(
    input: Parameters<CryptoKeyRecordRepository["register"]>[0],
  ): Promise<CryptoKeyRecord>;
  list(): Promise<CryptoKeyRecord[]>;
  retire(keyId: string): Promise<boolean>;
}

describe("Cryptographic key records", () => {
  test("registers key metadata without private material", async () => {
    let registered:
      | Parameters<CryptoKeyRecordRepository["register"]>[0]
      | undefined;
    const repository: KeyRecordStore = {
      async register(input: Parameters<CryptoKeyRecordRepository["register"]>[0]) {
        registered = input;
        return {
          id: "key-row-id",
          keyId: input.keyId,
          keyVersion: input.keyVersion,
          provider: input.provider,
          mode: input.mode,
          status: "active" as const,
          publicKeyRef: input.publicKeyRef,
          privateKeyRef: "env://classical:1",
          createdAt: new Date("2026-12-12T17:20:00.000Z"),
          activatedAt: new Date("2026-12-12T17:20:00.000Z"),
          retiredAt: null,
        };
      },
      async list() {
        return [];
      },
      async retire() {
        return true;
      },
    };
    const service = new KeyRegistrationService(repository);

    const record = await service.register({
      keyId: "classical-v1",
      keyVersion: 1,
      provider: "classical",
      mode: "classical-only",
      publicKeyRef: null,
    });

    expect(record.keyId).toBe("classical-v1");
    expect(record.privateKeyRef).toBe("env://classical:1");
    expect(registered?.keyId).toBe("classical-v1");
  });

  test("rejects invalid key IDs and versions", async () => {
    const repository: KeyRecordStore = {
      async register() {
        throw new Error("not used");
      },
      async list() {
        return [];
      },
      async retire() {
        return true;
      },
    };
    const service = new KeyRegistrationService(repository);

    await expect(
      service.register({
        keyId: "",
        keyVersion: 0,
        provider: "classical",
        mode: "classical-only",
        publicKeyRef: null,
      }),
    ).rejects.toThrow("Valid key ID");
  });
});
