import { describe, expect, test } from "bun:test";
import { Elysia } from "elysia";
import { createAdminRoutes } from "../../src/modules/admin/admin.routes";

function createHarness(options?: {
  authenticatedUserId?: string;
  hasPermission?: boolean;
}) {
  return new Elysia().use(
    createAdminRoutes({
      async authenticateAccessToken(token) {
        if (token !== "valid-token") {
          throw new Error("invalid");
        }
        return {
          sessionId: "session-id",
          userId: options?.authenticatedUserId ?? "admin-id",
        };
      },
      async requirePermission(_userId, permission) {
        if (options?.hasPermission === false) {
          throw new Error("denied");
        }
        expect(permission).toBeTruthy();
      },
      async listUsers(limit, offset) {
        return [
          {
            id: "user-id",
            email: "admin@example.com",
            isActive: true,
            mfaEnabled: false,
            createdAt: new Date("2026-12-11T18:00:00.000Z"),
            roles: [],
          },
        ];
      },
      async createUser(email) {
        return {
          id: "new-user-id",
          email,
          isActive: true,
          createdAt: new Date("2026-12-11T18:00:00.000Z"),
        };
      },
      async setUserActive(userId, isActive) {
        return userId === "11111111-1111-4111-8111-111111111111" && isActive;
      },
      async listSessions() {
        return [];
      },
      async revokeSession(sessionId) {
        return sessionId === "22222222-2222-4222-8222-222222222222";
      },
      async assignRole() {
        return true;
      },
      async removeRole() {
        return true;
      },
    }),
  );
}

describe("Admin routes", () => {
  test("requires bearer authentication", async () => {
    const response = await createHarness().handle(
      new Request("http://localhost/admin/users"),
    );
    expect(response.status).toBe(401);
  });

  test("returns 403 without RBAC permission", async () => {
    const response = await createHarness({ hasPermission: false }).handle(
      new Request("http://localhost/admin/users", {
        headers: { Authorization: "Bearer valid-token" },
      }),
    );
    expect(response.status).toBe(403);
  });

  test("creates a user with users:create permission", async () => {
    const response = await createHarness().handle(
      new Request("http://localhost/admin/users", {
        method: "POST",
        headers: {
          Authorization: "Bearer valid-token",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          email: "new@example.com",
          password: "temporary-password",
        }),
      }),
    );
    expect(response.status).toBe(201);
  });

  test("revokes a session with sessions:revoke permission", async () => {
    const response = await createHarness().handle(
      new Request(
        "http://localhost/admin/sessions/22222222-2222-4222-8222-222222222222",
        {
          method: "DELETE",
          headers: { Authorization: "Bearer valid-token" },
        },
      ),
    );
    expect(response.status).toBe(200);
  });
});
