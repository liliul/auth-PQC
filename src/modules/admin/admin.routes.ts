import { Elysia, t } from "elysia";
import type { AdminUser, CreatedUser } from "../users/users.repository";
import type { AdminSession } from "../sessions/sessions.repository";
import type { AuditRecorder } from "../audit/audit.service";
import {
  getAuditRequestContext,
  recordAuditSafely,
} from "../audit/audit-context";

export interface AdminRoutes {
  authenticateAccessToken(token: string): Promise<{
    sessionId: string;
    userId: string;
  }>;
  requirePermission(userId: string, permission: string): Promise<void>;
  listUsers(limit: number, offset: number): Promise<AdminUser[]>;
  createUser(email: string, password: string): Promise<CreatedUser>;
  setUserActive(userId: string, isActive: boolean): Promise<boolean>;
  listSessions(limit: number, offset: number): Promise<AdminSession[]>;
  revokeSession(sessionId: string): Promise<boolean>;
  assignRole(userId: string, roleId: string): Promise<boolean>;
  removeRole(userId: string, roleId: string): Promise<boolean>;
  revokeAllSessions?(userId: string): Promise<number>;
}

function readBearerToken(
  headers: Record<string, string | undefined>,
): string | null {
  const authorization = headers.authorization ?? headers.Authorization;
  const match = /^Bearer ([^\s]+)$/i.exec(authorization ?? "");
  return match?.[1] ?? null;
}

function queryLimit(value: unknown): number {
  const parsed = Number(value ?? "100");
  return Number.isSafeInteger(parsed)
    ? Math.min(Math.max(parsed, 1), 1_000)
    : 100;
}

function queryOffset(value: unknown): number {
  const parsed = Number(value ?? "0");
  return Number.isSafeInteger(parsed) ? Math.max(parsed, 0) : 0;
}

export function createAdminRoutes(
  admin: AdminRoutes,
  audit?: AuditRecorder,
) {
  async function authorize(
    headers: Record<string, string | undefined>,
    set: { status?: number | string },
    permission: string,
  ): Promise<{ userId: string; sessionId: string } | null> {
    const token = readBearerToken(headers);
    if (!token) {
      set.status = 401;
      return null;
    }

    let identity: { userId: string; sessionId: string };
    try {
      identity = await admin.authenticateAccessToken(token);
    } catch {
      set.status = 401;
      return null;
    }

    try {
      await admin.requirePermission(identity.userId, permission);
      return identity;
    } catch {
      set.status = 403;
      return null;
    }
  }

  return new Elysia({ name: "admin-routes" })
    .get(
      "/admin/users",
      async ({ headers, set, query, request, server }) => {
        const context = getAuditRequestContext(request, server);
        const identity = await authorize(headers, set, "users:read");
        if (!identity) return { error: "Not authorized" };

        const limit = queryLimit(query.limit);
        const offset = queryOffset(query.offset);
        const items = await admin.listUsers(limit, offset);
        await recordAuditSafely(audit, {
          eventType: "admin.users.list",
          actorUserId: identity.userId,
          sessionId: identity.sessionId,
          outcome: "success",
          ipAddress: context.ipAddress,
          userAgent: context.userAgent,
          details: { limit, offset },
        });
        return { items, limit, offset };
      },
    )
    .post(
      "/admin/users",
      async ({ headers, body, set, request, server }) => {
        const context = getAuditRequestContext(request, server);
        const identity = await authorize(headers, set, "users:create");
        if (!identity) return { error: "Not authorized" };

        try {
          const user = await admin.createUser(body.email, body.password);
          await recordAuditSafely(audit, {
            eventType: "admin.users.create",
            actorUserId: identity.userId,
            sessionId: identity.sessionId,
            outcome: "success",
            ipAddress: context.ipAddress,
            userAgent: context.userAgent,
            details: { createdUserId: user.id },
          });
          set.status = 201;
          return user;
        } catch (error) {
          await recordAuditSafely(audit, {
            eventType: "admin.users.create",
            actorUserId: identity.userId,
            sessionId: identity.sessionId,
            outcome: "failure",
            ipAddress: context.ipAddress,
            userAgent: context.userAgent,
          });
          if (error instanceof Error && error.message.includes("valid email")) {
            set.status = 400;
            return { error: error.message };
          }
          throw error;
        }
      },
      {
        body: t.Object({
          email: t.String({ minLength: 1, maxLength: 320 }),
          password: t.String({ minLength: 1, maxLength: 1024 }),
        }),
      },
    )
    .patch(
      "/admin/users/:id",
      async ({ headers, params, body, set, request, server }) => {
        const context = getAuditRequestContext(request, server);
        const identity = await authorize(headers, set, "users:disable");
        if (!identity) return { error: "Not authorized" };

        const updated = await admin.setUserActive(params.id, body.isActive);
        await recordAuditSafely(audit, {
          eventType: "admin.users.update",
          actorUserId: identity.userId,
          sessionId: identity.sessionId,
          outcome: updated ? "success" : "failure",
          ipAddress: context.ipAddress,
          userAgent: context.userAgent,
          details: { targetUserId: params.id, isActive: body.isActive },
        });
        if (!updated) {
          set.status = 404;
          return { error: "User not found" };
        }
        return { id: params.id, isActive: body.isActive };
      },
      {
        params: t.Object({ id: t.String({ format: "uuid" }) }),
        body: t.Object({ isActive: t.Boolean() }),
      },
    )
    .get(
      "/admin/sessions",
      async ({ headers, set, query, request, server }) => {
        const context = getAuditRequestContext(request, server);
        const identity = await authorize(headers, set, "sessions:read");
        if (!identity) return { error: "Not authorized" };

        const limit = queryLimit(query.limit);
        const offset = queryOffset(query.offset);
        const items = await admin.listSessions(limit, offset);
        await recordAuditSafely(audit, {
          eventType: "admin.sessions.list",
          actorUserId: identity.userId,
          sessionId: identity.sessionId,
          outcome: "success",
          ipAddress: context.ipAddress,
          userAgent: context.userAgent,
          details: { limit, offset },
        });
        return { items, limit, offset };
      },
    )
    .delete(
      "/admin/sessions/:id",
      async ({ headers, params, set, request, server }) => {
        const context = getAuditRequestContext(request, server);
        const identity = await authorize(headers, set, "sessions:revoke");
        if (!identity) return { error: "Not authorized" };

        const revoked = await admin.revokeSession(params.id);
        await recordAuditSafely(audit, {
          eventType: "admin.sessions.revoke",
          actorUserId: identity.userId,
          sessionId: identity.sessionId,
          outcome: revoked ? "success" : "failure",
          ipAddress: context.ipAddress,
          userAgent: context.userAgent,
          details: { targetSessionId: params.id },
        });
        if (!revoked) {
          set.status = 404;
          return { error: "Session not found or already revoked" };
        }
        return { id: params.id, revoked: true };
      },
      {
        params: t.Object({ id: t.String({ format: "uuid" }) }),
      },
    )
    .delete(
      "/admin/sessions",
      async ({ headers, body, set, request, server }) => {
        const context = getAuditRequestContext(request, server);
        const identity = await authorize(headers, set, "sessions:revoke");
        if (!identity) return { error: "Not authorized" };

        const revokedCount = admin.revokeAllSessions
          ? await admin.revokeAllSessions(body.userId)
          : 0;
        await recordAuditSafely(audit, {
          eventType: "admin.sessions.revoke_all",
          actorUserId: identity.userId,
          sessionId: identity.sessionId,
          outcome: "success",
          ipAddress: context.ipAddress,
          userAgent: context.userAgent,
          details: {
            targetUserId: body.userId,
            revokedSessionCount: revokedCount,
          },
        });
        return {
          revoked: true,
          revokedSessionCount: revokedCount,
        };
      },
      {
        body: t.Object({
          userId: t.String({ format: "uuid" }),
        }),
      },
    )
    .put(
      "/admin/users/:id/roles/:roleId",
      async ({ headers, params, set, request, server }) => {
        const context = getAuditRequestContext(request, server);
        const identity = await authorize(headers, set, "users:update");
        if (!identity) return { error: "Not authorized" };

        const assigned = await admin.assignRole(params.id, params.roleId);
        await recordAuditSafely(audit, {
          eventType: "admin.users.assign_role",
          actorUserId: identity.userId,
          sessionId: identity.sessionId,
          outcome: assigned ? "success" : "failure",
          ipAddress: context.ipAddress,
          userAgent: context.userAgent,
          details: { targetUserId: params.id, roleId: params.roleId },
        });
        if (!assigned) {
          set.status = 409;
          return { error: "User role is already assigned or not found" };
        }
        return { assigned: true };
      },
      {
        params: t.Object({
          id: t.String({ format: "uuid" }),
          roleId: t.String({ format: "uuid" }),
        }),
      },
    )
    .delete(
      "/admin/users/:id/roles/:roleId",
      async ({ headers, params, set, request, server }) => {
        const context = getAuditRequestContext(request, server);
        const identity = await authorize(headers, set, "users:update");
        if (!identity) return { error: "Not authorized" };

        const removed = await admin.removeRole(params.id, params.roleId);
        await recordAuditSafely(audit, {
          eventType: "admin.users.remove_role",
          actorUserId: identity.userId,
          sessionId: identity.sessionId,
          outcome: removed ? "success" : "failure",
          ipAddress: context.ipAddress,
          userAgent: context.userAgent,
          details: { targetUserId: params.id, roleId: params.roleId },
        });
        if (!removed) {
          set.status = 409;
          return { error: "Role not assigned or the active user must keep a role" };
        }
        return { removed: true };
      },
      {
        params: t.Object({
          id: t.String({ format: "uuid" }),
          roleId: t.String({ format: "uuid" }),
        }),
      },
    );
}
