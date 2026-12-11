import { describe, expect, test } from "bun:test";
import { RefreshTokenReuseError } from "../../src/modules/tokens/refresh-token.service";
import { createRefreshRoutes } from "../../src/modules/tokens/refresh-token-routes";
import { Elysia } from "elysia";

describe("POST /auth/refresh", () => {
  test("returns a rotated refresh token and new access token", async () => {
    const app = new Elysia().use(
      createRefreshRoutes({
        async refresh() {
          return {
            accessToken: "new-access-token",
            tokenType: "Bearer" as const,
            expiresAt: new Date("2026-12-11T17:30:00.000Z"),
            refreshToken: "new-refresh-token",
            refreshTokenExpiresAt: new Date("2026-12-18T17:30:00.000Z"),
          };
        },
      }),
    );

    const response = await app.handle(
      new Request("http://localhost/auth/refresh", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          refreshToken: "a".repeat(43),
        }),
      }),
    );

    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      accessToken: "new-access-token",
      tokenType: "Bearer",
      expiresAt: "2026-12-11T17:30:00.000Z",
      refreshToken: "new-refresh-token",
      refreshTokenExpiresAt: "2026-12-18T17:30:00.000Z",
    });
  });

  test("returns 401 for reuse or invalid refresh tokens", async () => {
    const app = new Elysia().use(
      createRefreshRoutes({
        async refresh() {
          throw new RefreshTokenReuseError();
        },
      }),
    );

    const response = await app.handle(
      new Request("http://localhost/auth/refresh", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          refreshToken: "a".repeat(43),
        }),
      }),
    );

    expect(response.status).toBe(401);
  });
});
