import { Elysia, t } from "elysia";
import type {
  PermissionRecord,
  RoleRecord,
  RolesRepository,
} from "./roles.repository";
import type { AuditRecorder } from "../audit/audit.service";
import {
  getAuditRequestContext,
  recordAuditSafely,
} from "../audit/audit-context";

export interface RolesRoutes {
  authenticateAccessToken(token: string): Promise<{
    sessionId: string;
    userId: string;
  }>;
  requirePermission(userId: string, permission: string): Promise<void>;
  listRoles(limit: number, offset: number): Promise<RoleRecord[]>;
  createRole(name: string, description: string | null): Promise<RoleRecord>;
  listPermissions(
    limit: number,
    offset: number,
  ): Promise<PermissionRecord[]>;
  createPermission(
    permissionKey: string,
    description: string | null,
  ): Promise<PermissionRecord>;
  assignPermission(roleId: string, permissionId: string): Promise<boolean>;
  removePermission(roleId: string, permissionId: string): Promise<boolean>;
}

function bearer(headers: Record<string, string | undefined>): string | null {
  const match = /^Bearer ([^\s]+)$/i.exec(
    headers.authorization ?? headers.Authorization ?? "",
  );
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

export function createRolesRoutes(
  routes: RolesRoutes,
  audit?: AuditRecorder,
) {
  async function authorize(
    headers: Record<string, string | undefined>,
    set: { status?: number | string },
    permission: string,
  ) {
    const token = bearer(headers);
    if (!token) {
      set.status = 401;
      return null;
    }

    let identity: { sessionId: string; userId: string };
    try {
      identity = await routes.authenticateAccessToken(token);
    } catch {
      set.status = 401;
      return null;
    }

    try {
      await routes.requirePermission(identity.userId, permission);
      return identity;
    } catch {
      set.status = 403;
      return null;
    }
  }

  return new Elysia({ name: "roles-routes" })
    .get(
      "/admin/roles",
      async ({ headers, set, query, request, server }) => {
        const identity = await authorize(headers, set, "roles:create");
        if (!identity) return { error: "Not authorized" };
        const limit = queryLimit(query.limit);
        const offset = queryOffset(query.offset);
        const items = await routes.listRoles(limit, offset);
        const context = getAuditRequestContext(request, server);
        await recordAuditSafely(audit, {
          eventType: "admin.roles.list",
          actorUserId: identity.userId,
          sessionId: identity.sessionId,
          outcome: "success",
          ipAddress: context.ipAddress,
          userAgent: context.userAgent,
        });
        return { items, limit, offset };
      },
    )
    .post(
      "/admin/roles",
      async ({ headers, body, set, request, server }) => {
        const identity = await authorize(headers, set, "roles:read");
        if (!identity) return { error: "Not authorized" };
        try {
          const role = await routes.createRole(
            body.name,
            body.description ?? null,
          );
          const context = getAuditRequestContext(request, server);
          await recordAuditSafely(audit, {
            eventType: "admin.roles.create",
            actorUserId: identity.userId,
            sessionId: identity.sessionId,
            outcome: "success",
            ipAddress: context.ipAddress,
            userAgent: context.userAgent,
            details: { roleId: role.id, name: role.name },
          });
          set.status = 201;
          return role;
        } catch (error) {
          if (error instanceof Error && error.message.includes("unique")) {
            set.status = 409;
            return { error: "Role already exists" };
          }
          throw error;
        }
      },
      {
        body: t.Object({
          name: t.String({ minLength: 1, maxLength: 80 }),
          description: t.Optional(t.String({ maxLength: 1000 })),
        }),
      },
    )
    .get(
      "/admin/permissions",
      async ({ headers, set, query, request, server }) => {
        const identity = await authorize(headers, set, "permissions:create");
        if (!identity) return { error: "Not authorized" };
        const limit = queryLimit(query.limit);
        const offset = queryOffset(query.offset);
        const items = await routes.listPermissions(limit, offset);
        const context = getAuditRequestContext(request, server);
        await recordAuditSafely(audit, {
          eventType: "admin.permissions.list",
          actorUserId: identity.userId,
          sessionId: identity.sessionId,
          outcome: "success",
          ipAddress: context.ipAddress,
          userAgent: context.userAgent,
        });
        return { items, limit, offset };
      },
    )
    .post(
      "/admin/permissions",
      async ({ headers, body, set, request, server }) => {
        const identity = await authorize(headers, set, "permissions:read");
        if (!identity) return { error: "Not authorized" };
        try {
          const permission = await routes.createPermission(
            body.permissionKey,
            body.description ?? null,
          );
          const context = getAuditRequestContext(request, server);
          await recordAuditSafely(audit, {
            eventType: "admin.permissions.create",
            actorUserId: identity.userId,
            sessionId: identity.sessionId,
            outcome: "success",
            ipAddress: context.ipAddress,
            userAgent: context.userAgent,
            details: {
              permissionId: permission.id,
              permissionKey: permission.permissionKey,
            },
          });
          set.status = 201;
          return permission;
        } catch (error) {
          if (error instanceof Error && error.message.includes("unique")) {
            set.status = 409;
            return { error: "Permission already exists" };
          }
          throw error;
        }
      },
      {
        body: t.Object({
          permissionKey: t.String({ minLength: 1, maxLength: 120 }),
          description: t.Optional(t.String({ maxLength: 1000 })),
        }),
      },
    )
    .put(
      "/admin/roles/:roleId/permissions/:permissionId",
      async ({ headers, params, set, request, server }) => {
        const identity = await authorize(headers, set, "roles:update");
        if (!identity) return { error: "Not authorized" };
        const assigned = await routes.assignPermission(
          params.roleId,
          params.permissionId,
        );
        if (!assigned) {
          set.status = 409;
          return { error: "Role permission is already assigned" };
        }
        const context = getAuditRequestContext(request, server);
        await recordAuditSafely(audit, {
          eventType: "admin.roles.assign_permission",
          actorUserId: identity.userId,
          sessionId: identity.sessionId,
          outcome: "success",
          ipAddress: context.ipAddress,
          userAgent: context.userAgent,
          details: {
            roleId: params.roleId,
            permissionId: params.permissionId,
          },
        });
        return { assigned: true };
      },
      {
        params: t.Object({
          roleId: t.String({ format: "uuid" }),
          permissionId: t.String({ format: "uuid" }),
        }),
      },
    )
    .delete(
      "/admin/roles/:roleId/permissions/:permissionId",
      async ({ headers, params, set, request, server }) => {
        const identity = await authorize(headers, set, "roles:update");
        if (!identity) return { error: "Not authorized" };
        const removed = await routes.removePermission(
          params.roleId,
          params.permissionId,
        );
        if (!removed) {
          set.status = 404;
          return { error: "Role permission not found" };
        }
        const context = getAuditRequestContext(request, server);
        await recordAuditSafely(audit, {
          eventType: "admin.roles.remove_permission",
          actorUserId: identity.userId,
          sessionId: identity.sessionId,
          outcome: "success",
          ipAddress: context.ipAddress,
          userAgent: context.userAgent,
          details: {
            roleId: params.roleId,
            permissionId: params.permissionId,
          },
        });
        return { removed: true };
      },
      {
        params: t.Object({
          roleId: t.String({ format: "uuid" }),
          permissionId: t.String({ format: "uuid" }),
        }),
      },
    );
}
