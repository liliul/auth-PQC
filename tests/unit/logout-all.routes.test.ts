import { describe, expect, test } from "bun:test";
import { Elysia } from "elysia";
import { createAuthRoutes } from "../../src/modules/auth/auth.routes";
import { createAdminRoutes } from "../../src/modules/admin/admin.routes";

describe("Logout all routes", () => {
  test("POST /auth/logout-all revokes all user sessions", async () => {
    const app = new Elysia().use(
      createAuthRoutes({
        async login() {
          throw new Error("not used");
        },
        async authenticateAccessToken() {
          return { sessionId: "session-id", userId: "user-id" };
        },
        async revokeCurrentSession() {
          return true;
        },
        async revokeAllSessions(userId) {
          return userId === "user-id" ? 3 : 0;
        },
      }),
    );

    const response = await app.handle(
      new Request("http://localhost/auth/logout-all", {
        method: "POST",
        headers: { Authorization: "Bearer valid-token" },
      }),
    );

    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      status: "logged_out_all",
      revokedSessionCount: 3,
    });
  });

  test("DELETE /admin/sessions requires sessions:revoke and revokes target user", async () => {
    let revokedUserId = "";
    const app = new Elysia().use(
      createAdminRoutes({
        async authenticateAccessToken() {
          return { sessionId: "session-id", userId: "admin-id" };
        },
        async requirePermission(_userId, permission) {
          if (permission !== "sessions:revoke") {
            throw new Error("denied");
          }
        },
        async listUsers() {
          return [];
        },
        async createUser() {
          throw new Error("not used");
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
        async revokeAllSessions(userId) {
          revokedUserId = userId;
          return 4;
        },
      }),
    );

    const response = await app.handle(
      new Request("http://localhost/admin/sessions", {
        method: "DELETE",
        headers: {
          Authorization: "Bearer valid-token",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          userId: "11111111-1111-4111-8111-111111111111",
        }),
      }),
    );

    expect(response.status).toBe(200);
    expect(revokedUserId).toBe("11111111-1111-4111-8111-111111111111");
  });
});
