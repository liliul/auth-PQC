import { describe, expect, test } from "bun:test";
import { Elysia } from "elysia";
import { createBearerIdentityGuard } from "../../src/security/middleware/authorization.middleware";

describe("Bearer authorization guard", () => {
  test("allows an active session with the required permission", async () => {
    const guard = createBearerIdentityGuard(
      {
        async authenticateAccessToken(token) {
          if (token !== "valid-token") {
            throw new Error("invalid token");
          }
          return {
            userId: "user-id",
            sessionId: "session-id",
            tokenId: "token-id",
            issuedAt: 1,
            expiresAt: 2,
          };
        },
      },
      {
        async requirePermission(userId, permissionKey) {
          if (userId !== "user-id" || permissionKey !== "users:read") {
            throw new Error("denied");
          }
        },
      },
      "users:read",
    );

    const app = new Elysia().get("/admin/users", () => ({ users: [] }), {
      beforeHandle: guard,
    });

    const response = await app.handle(
      new Request("http://localhost/admin/users", {
        headers: { Authorization: "Bearer valid-token" },
      }),
    );
    expect(response.status).toBe(200);
  });

  test("returns 401 for missing or invalid bearer tokens", async () => {
    const guard = createBearerIdentityGuard(
      {
        async authenticateAccessToken() {
          throw new Error("invalid token");
        },
      },
      {
        async requirePermission() {},
      },
      "users:read",
    );
    const app = new Elysia().get("/admin/users", () => ({ users: [] }), {
      beforeHandle: guard,
    });

    const missing = await app.handle(
      new Request("http://localhost/admin/users"),
    );
    const invalid = await app.handle(
      new Request("http://localhost/admin/users", {
        headers: { Authorization: "Bearer invalid-token" },
      }),
    );

    expect(missing.status).toBe(401);
    expect(invalid.status).toBe(401);
  });

  test("returns 403 when a valid session lacks the permission", async () => {
    const guard = createBearerIdentityGuard(
      {
        async authenticateAccessToken() {
          return {
            userId: "user-id",
            sessionId: "session-id",
            tokenId: "token-id",
            issuedAt: 1,
            expiresAt: 2,
          };
        },
      },
      {
        async requirePermission() {
          throw new Error("denied");
        },
      },
      "users:read",
    );
    const app = new Elysia().get("/admin/users", () => ({ users: [] }), {
      beforeHandle: guard,
    });

    const response = await app.handle(
      new Request("http://localhost/admin/users", {
        headers: { Authorization: "Bearer valid-token" },
      }),
    );

    expect(response.status).toBe(403);
  });
});
