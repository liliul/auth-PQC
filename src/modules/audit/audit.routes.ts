import { Elysia } from "elysia";
import type { AuditLog } from "./audit.repository";

export interface AuditRoutes {
  authenticateAccessToken(token: string): Promise<{
    sessionId: string;
    userId: string;
  }>;
  requireAuditPermission(userId: string): Promise<void>;
  list(limit?: number, offset?: number): Promise<AuditLog[]>;
}

function readBearerToken(
  headers: Record<string, string | undefined>,
): string | null {
  const authorization = headers.authorization ?? headers.Authorization;
  const match = /^Bearer ([^\s]+)$/i.exec(authorization ?? "");
  return match?.[1] ?? null;
}

export function createAuditRoutes(audit: AuditRoutes) {
  return new Elysia({ name: "audit-routes" }).get(
    "/admin/audit",
    async ({ headers, set, query }) => {
      const token = readBearerToken(headers);
      if (!token) {
        set.status = 401;
        return { error: "Bearer access token required" };
      }

      let identity: { sessionId: string; userId: string };
      try {
        identity = await audit.authenticateAccessToken(token);
      } catch {
        set.status = 401;
        return { error: "Invalid or inactive session" };
      }

      try {
        await audit.requireAuditPermission(identity.userId);
      } catch {
        set.status = 403;
        return { error: "Access denied" };
      }

      const limitValue = Number(query.limit ?? "100");
      const offsetValue = Number(query.offset ?? "0");
      const limit = Number.isSafeInteger(limitValue)
        ? Math.min(Math.max(limitValue, 1), 1_000)
        : 100;
      const offset = Number.isSafeInteger(offsetValue)
        ? Math.max(offsetValue, 0)
        : 0;

      return {
        items: await audit.list(limit, offset),
        limit,
        offset,
      };
    },
  );
}
