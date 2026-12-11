import { describe, expect, test } from "bun:test";
import { MfaService } from "../../src/modules/mfa/mfa.service";
import type { MfaRepository } from "../../src/modules/mfa/mfa.repository";

function createRepository(overrides: Partial<MfaRepository> = {}) {
  return {
    upsertSetupSecret: async () => {},
    getSecret: async () => null,
    confirmAndEnable: async () => true,
    verifyTimeStep: async () => true,
    replaceRecoveryCodes: async () => {},
    consumeRecoveryCode: async () => true,
    ...overrides,
  } as MfaRepository;
}

describe("MfaService", () => {
  test("creates a setup with URI, QR code and hashed recovery codes", async () => {
    let storedHashes: string[] = [];
    const repository = createRepository({
      replaceRecoveryCodes: async (_userId, codeHashes) => {
        storedHashes = codeHashes;
      },
    });
    const service = new MfaService(repository);

    const setup = await service.setup("user-id", "admin@example.com");

    expect(setup.secret).toMatch(/^[A-Z2-7]+$/);
    expect(setup.otpauthUri).toContain("otpauth://totp/");
    expect(setup.qrCodeDataUrl).toStartWith("data:image/png;base64,");
    expect(setup.recoveryCodes).toHaveLength(10);
    expect(storedHashes).toHaveLength(10);
    expect(storedHashes.every((hash) => /^[a-f0-9]{64}$/.test(hash))).toBe(
      true,
    );
  });

  test("accepts the current TOTP code and enables MFA", async () => {
    let enabledTimeStep = -1;
    const secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    const repository = createRepository({
      getSecret: async () => ({
        secret,
        enabled: false,
        lastUsedTimeStep: null,
      }),
      confirmAndEnable: async (_userId, timeStep) => {
        enabledTimeStep = timeStep;
        return true;
      },
    });
    const service = new MfaService(repository);
    const code = service.generateCode(secret);

    await service.enable("user-id", code);

    expect(enabledTimeStep).toBeGreaterThan(0);
  });

  test("rejects an invalid TOTP code", async () => {
    const repository = createRepository({
      getSecret: async () => ({
        secret: "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
        enabled: false,
        lastUsedTimeStep: null,
      }),
    });
    const service = new MfaService(repository);

    await expect(service.enable("user-id", "000000")).rejects.toThrow(
      "Invalid MFA code",
    );
  });

  test("rejects reuse and normalizes recovery codes", async () => {
    let consumedHash = "";
    const repository = createRepository({
      getSecret: async () => ({
        secret: "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
        enabled: true,
        lastUsedTimeStep: 100,
      }),
      verifyTimeStep: async () => false,
      consumeRecoveryCode: async (_userId, codeHash) => {
        consumedHash = codeHash;
        return true;
      },
    });
    const service = new MfaService(repository);
    const code = service.generateCode(
      "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
    );

    expect(await service.verifyTotp("user-id", code)).toBe(false);
    expect(
      await service.verifyRecoveryCode(
        "user-id",
        "ABCD1-EFGH2",
      ),
    ).toBe(true);
    expect(consumedHash).toBe(
      service.hashRecoveryCode("ABCD1-EFGH2"),
    );
  });
});
