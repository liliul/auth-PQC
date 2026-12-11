import { describe, expect, test } from "bun:test";
import { Elysia } from "elysia";
import { createAuditRoutes } from "../../src/modules/audit/audit.routes";

function createHarness() {
  return new Elysia().use(
    createAuditRoutes({
      async authenticateAccessToken(token) {
        if (token !== "valid-token") {
          throw new Error("invalid");
        }
        return { sessionId: "session-id", userId: "user-id" };
      },
      async requireAuditPermission(userId) {
        if (userId !== "auditor-id") {
          throw new Error("denied");
        }
      },
      async list(limit, offset) {
        return [
          {
            id: "log-id",
            eventType: "auth.login.success",
            outcome: "success",
            limit,
            offset,
            createdAt: new Date("2026-12-11T18:00:00.000Z"),
          } as never,
        ];
      },
    }),
  );
}

describe("Audit routes", () => {
  test("requires bearer authentication", async () => {
    const response = await createHarness().handle(
      new Request("http://localhost/admin/audit"),
    );
    expect(response.status).toBe(401);
  });

  test("rejects a valid session without audit permission", async () => {
    const app = new Elysia().use(
      createAuditRoutes({
        async authenticateAccessToken() {
          return { sessionId: "session-id", userId: "user-id" };
        },
        async requireAuditPermission() {
          throw new Error("denied");
        },
        async list() {
          return [];
        },
      }),
    );
    const response = await app.handle(
      new Request("http://localhost/admin/audit", {
        headers: { Authorization: "Bearer valid-token" },
      }),
    );
    expect(response.status).toBe(403);
  });

  test("returns audit items for an authorized auditor", async () => {
    const app = new Elysia().use(
      createAuditRoutes({
        async authenticateAccessToken() {
          return { sessionId: "session-id", userId: "auditor-id" };
        },
        async requireAuditPermission() {},
        async list(limit, offset) {
          expect(limit).toBe(25);
          expect(offset).toBe(50);
          return [];
        },
      }),
    );
    const response = await app.handle(
      new Request(
        "http://localhost/admin/audit?limit=25&offset=50",
        {
          headers: { Authorization: "Bearer valid-token" },
        },
      ),
    );

    expect(response.status).toBe(200);
  });
});
