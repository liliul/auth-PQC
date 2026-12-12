import { describe, expect, test } from "bun:test";
import { Elysia } from "elysia";
import { createAdminRoutes } from "../../src/modules/admin/admin.routes";

function createHarness(hasPermission = true) {
  return new Elysia().use(
    createAdminRoutes({
      async authenticateAccessToken(token) {
        if (token !== "valid-token") {
          throw new Error("invalid");
        }
        return { sessionId: "session-id", userId: "admin-id" };
      },
      async requirePermission() {
        if (!hasPermission) {
          throw new Error("denied");
        }
      },
      async listUsers() {
        return [];
      },
      async createUser(email) {
        return {
          id: "11111111-1111-4111-8111-111111111111",
          email,
          isActive: true,
          createdAt: new Date("2026-12-12T16:00:00.000Z"),
        };
      },
      async setUserActive() {
        return true;
      },
      async listSessions() {
        return [];
      },
      async revokeSession() {
        return true;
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

describe("User role assignment routes", () => {
  test("assigns a role with users:update permission", async () => {
    const response = await createHarness().handle(
      new Request(
        "http://localhost/admin/users/11111111-1111-4111-8111-111111111111/roles/22222222-2222-4222-8222-222222222222",
        {
          method: "PUT",
          headers: { Authorization: "Bearer valid-token" },
        },
      ),
    );
    expect(response.status).toBe(200);
  });

  test("removes a role with users:update permission", async () => {
    const response = await createHarness().handle(
      new Request(
        "http://localhost/admin/users/11111111-1111-4111-8111-111111111111/roles/22222222-2222-4222-8222-222222222222",
        {
          method: "DELETE",
          headers: { Authorization: "Bearer valid-token" },
        },
      ),
    );
    expect(response.status).toBe(200);
  });

  test("returns 403 without users:update permission", async () => {
    const response = await createHarness(false).handle(
      new Request(
        "http://localhost/admin/users/11111111-1111-4111-8111-111111111111/roles/22222222-2222-4222-8222-222222222222",
        {
          method: "PUT",
          headers: { Authorization: "Bearer valid-token" },
        },
      ),
    );
    expect(response.status).toBe(403);
  });
});
