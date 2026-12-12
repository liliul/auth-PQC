import { describe, expect, test } from "bun:test";
import { Elysia } from "elysia";
import { createPasswordRoutes } from "../../src/modules/password/password.routes";

function createHarness() {
  return new Elysia().use(
    createPasswordRoutes({
      async authenticateAccessToken() {
        return { sessionId: "session-id", userId: "user-id" };
      },
      async findCredentialById() {
        return { passwordHash: "argon2id-user-hash" };
      },
      async changePassword() {
        return true;
      },
      async forgotPassword() {
        return "reset-token";
      },
      async resetPassword() {
        return { success: true };
      },
    }),
  );
}

describe("Password routes", () => {
  test("forgot password always returns the generic response", async () => {
    const response = await createHarness().handle(
      new Request("http://localhost/auth/forgot-password", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "missing@example.com" }),
      }),
    );
    expect(response.status).toBe(200);
  });

  test("change password requires a bearer token", async () => {
    const response = await createHarness().handle(
      new Request("http://localhost/auth/change-password", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          currentPassword: "current-password",
          newPassword: "new-secure-password",
        }),
      }),
    );
    expect(response.status).toBe(401);
  });

  test("reset password accepts a valid token shape", async () => {
    const response = await createHarness().handle(
      new Request("http://localhost/auth/reset-password", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          token: "a".repeat(43),
          newPassword: "new-secure-password",
        }),
      }),
    );
    expect(response.status).toBe(200);
  });
});
