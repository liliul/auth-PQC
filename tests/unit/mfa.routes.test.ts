import { describe, expect, test } from "bun:test";
import { Elysia } from "elysia";
import { createMfaRoutes } from "../../src/modules/mfa/mfa.routes";

function createRouteHarness() {
  return new Elysia().use(
    createMfaRoutes({
      async authenticateAccessToken() {
        return { sessionId: "session-id", userId: "user-id" };
      },
      async findEmailById() {
        return "admin@example.com";
      },
      async setup() {
        return {
          secret: "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
          otpauthUri: "otpauth://totp/Test",
          qrCodeDataUrl: "data:image/png;base64,test",
          recoveryCodes: ["ABCDE-FGHIJ"],
        };
      },
      async enable() {},
      async disable() {},
      async verifyTotp() {
        return true;
      },
      async verifyRecoveryCode() {
        return true;
      },
      async verifyMfa() {
        return {
          accessToken: "access-token",
          tokenType: "Bearer",
          expiresAt: new Date("2026-12-11T18:00:00.000Z"),
        };
      },
    }),
  );
}

describe("MFA routes", () => {
  test("setup and enable require an authenticated bearer session", async () => {
    const app = createRouteHarness();

    const setupResponse = await app.handle(
      new Request("http://localhost/auth/2fa/setup", {
        method: "POST",
        headers: { Authorization: "Bearer valid-token" },
      }),
    );
    const enableResponse = await app.handle(
      new Request("http://localhost/auth/2fa/enable", {
        method: "POST",
        headers: {
          Authorization: "Bearer valid-token",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ code: "123456" }),
      }),
    );

    expect(setupResponse.status).toBe(200);
    expect(enableResponse.status).toBe(200);
  });

  test("TOTP and recovery verification return login tokens", async () => {
    const app = createRouteHarness();

    const totpResponse = await app.handle(
      new Request("http://localhost/auth/2fa/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          challengeId: "4c3c4e12-1e50-4cb1-a0df-efaf4b2a8f0d",
          code: "123456",
        }),
      }),
    );
    const recoveryResponse = await app.handle(
      new Request("http://localhost/auth/2fa/recovery", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          challengeId: "4c3c4e12-1e50-4cb1-a0df-efaf4b2a8f0d",
          recoveryCode: "ABCDE-FGHIJ",
        }),
      }),
    );

    expect(totpResponse.status).toBe(200);
    expect(recoveryResponse.status).toBe(200);
  });
});
