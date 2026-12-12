import { describe, expect, test } from "bun:test";
import { Elysia } from "elysia";
import { createRolesRoutes } from "../../src/modules/roles/roles.routes";

function createHarness(hasPermission = true) {
  return new Elysia().use(
    createRolesRoutes({
      async authenticateAccessToken(token) {
        if (token !== "valid-token") {
          throw new Error("invalid");
        }
        return { sessionId: "session-id", userId: "admin-id" };
      },
      async requirePermission(_userId, _permission) {
        if (!hasPermission) {
          throw new Error("denied");
        }
      },
      async listRoles() {
        return [];
      },
      async createRole(name, description) {
        return {
          id: "11111111-1111-4111-8111-111111111111",
          name,
          description,
          createdAt: new Date("2026-12-11T21:00:00.000Z"),
        };
      },
      async listPermissions() {
        return [];
      },
      async createPermission(permissionKey, description) {
        return {
          id: "22222222-2222-4222-8222-222222222222",
          permissionKey,
          description,
          createdAt: new Date("2026-12-11T21:00:00.000Z"),
        };
      },
      async assignPermission() {
        return true;
      },
      async removePermission() {
        return true;
      },
    }),
  );
}

describe("Roles and permissions routes", () => {
  test("requires bearer authentication", async () => {
    const response = await createHarness().handle(
      new Request("http://localhost/admin/roles"),
    );
    expect(response.status).toBe(401);
  });

  test("returns 403 without RBAC permission", async () => {
    const response = await createHarness(false).handle(
      new Request("http://localhost/admin/roles", {
        headers: { Authorization: "Bearer valid-token" },
      }),
    );
    expect(response.status).toBe(403);
  });

  test("creates a role with roles:create permission", async () => {
    const response = await createHarness().handle(
      new Request("http://localhost/admin/roles", {
        method: "POST",
        headers: {
          Authorization: "Bearer valid-token",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          name: "security_operator",
          description: "Operacoes de seguranca",
        }),
      }),
    );
    expect(response.status).toBe(201);
  });

  test("lists permissions and assigns/removes one", async () => {
    const app = createHarness();
    const listResponse = await app.handle(
      new Request("http://localhost/admin/permissions", {
        headers: { Authorization: "Bearer valid-token" },
      }),
    );
    const assignResponse = await app.handle(
      new Request(
        "http://localhost/admin/roles/11111111-1111-4111-8111-111111111111/permissions/22222222-2222-4222-8222-222222222222",
        {
          method: "PUT",
          headers: { Authorization: "Bearer valid-token" },
        },
      ),
    );
    const removeResponse = await app.handle(
      new Request(
        "http://localhost/admin/roles/11111111-1111-4111-8111-111111111111/permissions/22222222-2222-4222-8222-222222222222",
        {
          method: "DELETE",
          headers: { Authorization: "Bearer valid-token" },
        },
      ),
    );
    expect(listResponse.status).toBe(200);
    expect(assignResponse.status).toBe(200);
    expect(removeResponse.status).toBe(200);
  });
});
