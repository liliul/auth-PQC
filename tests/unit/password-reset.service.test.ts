import { describe, expect, test } from "bun:test";
import { PasswordResetService } from "../../src/modules/password/password-reset.service";
import { PasswordService } from "../../src/modules/password/password.service";

describe("PasswordResetService", () => {
  test("creates a reset token for known users and stores only its hash", async () => {
    let storedHash = "";
    const service = new PasswordResetService(
      {
        async findUserIdByEmail(email) {
          return email === "admin@example.com" ? "user-id" : null;
        },
        async issue(_userId, tokenHash) {
          storedHash = tokenHash;
        },
        async changePassword() {
          return true;
        },
        async resetPassword() {
          return "user-id";
        },
      },
      new PasswordService(),
    );

    const token = await service.forgotPassword(" Admin@Example.com ");

    expect(token).toBeString();
    expect(storedHash).toHaveLength(64);
    expect(storedHash).not.toBe(token);
  });

  test("does not reveal whether an unknown email exists", async () => {
    const service = new PasswordResetService(
      {
        async findUserIdByEmail() {
          return null;
        },
        async issue() {},
        async changePassword() {
          return true;
        },
        async resetPassword() {
          return null;
        },
      },
      new PasswordService(),
    );

    expect(
      await service.forgotPassword("missing@example.com"),
    ).toBeNull();
  });

  test("rejects weak reset passwords", async () => {
    const service = new PasswordResetService(
      {
        async findUserIdByEmail() {
          return "user-id";
        },
        async issue() {},
        async changePassword() {
          return true;
        },
        async resetPassword() {
          return "user-id";
        },
      },
      new PasswordService(),
    );

    await expect(
      service.resetPassword("a".repeat(43), "short"),
    ).rejects.toThrow("between 12 and 1024 characters");
  });
});
