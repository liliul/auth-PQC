import { describe, expect, test } from "bun:test";
import { createApp } from "../../src/app";
import { FixedWindowRateLimiter } from "../../src/security/rate-limit/rate-limiter";

describe("Authentication routes", () => {
  test("POST /auth/login returns a bearer access token", async () => {
    const app = createApp(
      async () => {},
      new FixedWindowRateLimiter(10, 60),
      {
        async login() {
          return {
            accessToken: "signed-access-token",
            tokenType: "Bearer" as const,
            expiresAt: new Date("2026-12-11T17:00:00.000Z"),
          };
        },
        async authenticateAccessToken() {
          return { sessionId: "session-id", userId: "user-id" };
        },
        async revokeCurrentSession() {
          return true;
        },
      },
    );

    const response = await app.handle(
      new Request("http://localhost/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email: "admin@example.com",
          password: "password",
        }),
      }),
    );

    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      accessToken: "signed-access-token",
      tokenType: "Bearer",
      expiresAt: "2026-12-11T17:00:00.000Z",
    });
  });

  test("POST /auth/logout validates and revokes the bearer session", async () => {
    let revoked: [string, string] | undefined;
    const app = createApp(
      async () => {},
      new FixedWindowRateLimiter(10, 60),
      {
        async login() {
          throw new Error("not used");
        },
        async authenticateAccessToken() {
          return { sessionId: "session-id", userId: "user-id" };
        },
        async revokeCurrentSession(sessionId, userId) {
          revoked = [sessionId, userId];
          return true;
        },
      },
    );

    const response = await app.handle(
      new Request("http://localhost/auth/logout", {
        method: "POST",
        headers: { Authorization: "Bearer valid-token" },
      }),
    );

    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ status: "logged_out" });
    expect(revoked).toEqual(["session-id", "user-id"]);
  });

  test("POST /auth/logout rejects a missing bearer token", async () => {
    const app = createApp(
      async () => {},
      new FixedWindowRateLimiter(10, 60),
      {
        async login() {
          throw new Error("not used");
        },
        async authenticateAccessToken() {
          throw new Error("invalid");
        },
        async revokeCurrentSession() {
          return false;
        },
      },
    );

    const response = await app.handle(
      new Request("http://localhost/auth/logout", { method: "POST" }),
    );
    expect(response.status).toBe(401);
  });
});
