import { Elysia, t } from "elysia";
import {
  InvalidRefreshTokenError,
  RefreshTokenReuseError,
} from "./refresh-token.service";
import type { AuditRecorder } from "../audit/audit.service";
import {
  getAuditRequestContext,
  recordAuditSafely,
} from "../audit/audit-context";

export interface RefreshRoutes {
  refresh(refreshToken: string): Promise<{
    accessToken: string;
    tokenType: "Bearer";
    expiresAt: Date;
    refreshToken: string;
    refreshTokenExpiresAt: Date;
    actorUserId?: string;
    sessionId?: string;
  }>;
}

export function createRefreshRoutes(
  authentication: RefreshRoutes,
  audit?: AuditRecorder,
) {
  return new Elysia({ name: "refresh-routes" }).post(
    "/auth/refresh",
    async ({ body, set, request, server }) => {
      const context = getAuditRequestContext(request, server);
      try {
        const result = await authentication.refresh(body.refreshToken);
        await recordAuditSafely(audit, {
          eventType: "auth.refresh.success",
          actorUserId: result.actorUserId,
          sessionId: result.sessionId,
          outcome: "success",
          ipAddress: context.ipAddress,
          userAgent: context.userAgent,
        });
        return {
          accessToken: result.accessToken,
          tokenType: result.tokenType,
          expiresAt: result.expiresAt,
          refreshToken: result.refreshToken,
          refreshTokenExpiresAt: result.refreshTokenExpiresAt,
        };
      } catch (error) {
        if (
          error instanceof InvalidRefreshTokenError ||
          error instanceof RefreshTokenReuseError
        ) {
          await recordAuditSafely(audit, {
            eventType: error instanceof RefreshTokenReuseError
              ? "auth.refresh.reuse_detected"
              : "auth.refresh.failure",
            outcome: error instanceof RefreshTokenReuseError ? "denied" : "failure",
            ipAddress: context.ipAddress,
            userAgent: context.userAgent,
          });
          set.status = 401;
          return { error: "Invalid or reused refresh token" };
        }
        await recordAuditSafely(audit, {
          eventType: "auth.refresh.failure",
          outcome: "failure",
          ipAddress: context.ipAddress,
          userAgent: context.userAgent,
          details: { reason: "internal_error" },
        });
        throw error;
      }
    },
    {
      detail: {
        tags: ["Authentication"],
        summary: "Rotate refresh token",
        description:
          "Returns a new access token and refresh token. Reuse revokes the family.",
      },
      body: t.Object({
        refreshToken: t.String({ minLength: 43, maxLength: 512 }),
      }),
    },
  );
}
